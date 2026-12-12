"""Linux ptrace backend (pure ctypes / stdlib, no external deps).

Strategy mirrors the lldb backend: the only breakable things are the
``cpdbd_t_<nid>`` tracer symbols; at every stop the step node id is read back
from the ``cpdbd_node`` global. Instead of a CLI driver we drive ptrace
directly:

  * children are launched with PTRACE_TRACEME (parent may trace without
    CAP_SYS_PTRACE, no /proc/sys/kernel/yama.ptrace_scope fiddling needed),
  * symbol addresses come from a minimal ELF64 .symtab/.dynsym parser plus the
    PIE load bias found in /proc/<pid>/maps,
  * breakpoints insert a 1-byte (x86-64 ``0xCC``) or 4-byte (AArch64
    ``BRK #0``) trap at the tracer entry; on SIGTRAP the original instruction
    is single-stepped and the trap re-inserted,
  * memory is read through /proc/<pid>/mem, registers through
    PTRACE_GETREGSET/NT_PRSTATUS (portable across x86-64 and AArch64).

Tested architecture coverage in CI: symbol parsing is unit-tested against an
ELF compiled on a Darwin host with clang; the driver itself requires a Linux
host (macOS CI falls back to lldb).
"""

from __future__ import annotations

import ctypes
import os
import re
import signal
import struct
import time

from cpdb.model import BreakpointKind, StopReason, TargetState

from .base import BackendProcess, BackendStop, DebugBackend, bp_symbol

try:
    import signal as _signal

    PTRACE_TRACEME = 0
    PTRACE_PEEKTEXT = 1
    PTRACE_POKETEXT = 4
    PTRACE_CONT = 7
    PTRACE_KILL = 8
    PTRACE_SINGLESTEP = 9
    PTRACE_GETREGSET = 0x4204
    PTRACE_DETACH = 17
    NT_PRSTATUS = 1
except Exception:  # pragma: no cover - importable but unusable
    PTRACE_TRACEME = PTRACE_PEEKTEXT = PTRACE_POKETEXT = 0
    PTRACE_CONT = PTRACE_KILL = PTRACE_SINGLESTEP = 0
    PTRACE_GETREGSET = NT_PRSTATUS = 0

_SIGTRAP = 5


class _IOVec(ctypes.Structure):
    _fields_ = [("iov_base", ctypes.c_void_p), ("iov_len", ctypes.c_size_t)]


class _UserRegsX86_64(ctypes.Structure):
    _fields_ = [
        ("r15", ctypes.c_uint64),
        ("r14", ctypes.c_uint64),
        ("r13", ctypes.c_uint64),
        ("r12", ctypes.c_uint64),
        ("rbp", ctypes.c_uint64),
        ("rbx", ctypes.c_uint64),
        ("r11", ctypes.c_uint64),
        ("r10", ctypes.c_uint64),
        ("r9", ctypes.c_uint64),
        ("r8", ctypes.c_uint64),
        ("rax", ctypes.c_uint64),
        ("rcx", ctypes.c_uint64),
        ("rdx", ctypes.c_uint64),
        ("rsi", ctypes.c_uint64),
        ("rdi", ctypes.c_uint64),
        ("orig_rax", ctypes.c_uint64),
        ("rip", ctypes.c_uint64),
        ("cs", ctypes.c_uint64),
        ("eflags", ctypes.c_uint64),
        ("rsp", ctypes.c_uint64),
        ("ss", ctypes.c_uint64),
        ("fs_base", ctypes.c_uint64),
        ("gs_base", ctypes.c_uint64),
        ("ds", ctypes.c_uint64),
        ("es", ctypes.c_uint64),
        ("fs", ctypes.c_uint64),
        ("gs", ctypes.c_uint64),
    ]


class _UserPtRegsAarch64(ctypes.Structure):
    _fields_ = [
        ("x", ctypes.c_uint64 * 31),
        ("sp", ctypes.c_uint64),
        ("pc", ctypes.c_uint64),
        ("pstate", ctypes.c_uint64),
    ]


_PC_REGS = {"pc", "rip", "eip"}
_SP_REGS = {"sp", "rsp", "esp"}


class PtraceBackend(DebugBackend):
    """Direct ptrace driver (Linux x86-64 / AArch64)."""

    name = "ptrace"

    def __init__(self):
        super().__init__()
        self.pid = 0
        self.binary_path = ""
        self._libc = ctypes.CDLL("libc.so.6", use_errno=True)
        self._arch = None  # 'x86_64' | 'aarch64'
        self._symbols: dict[str, int] = {}  # name -> link-time vaddr
        self._bias = 0  # PIE load bias
        self._node_addr = 0
        self._bps: dict[int, dict] = {}  # runtime addr -> trap state
        self._reflect: dict[int, list] = {}  # DebugBreakpoint refs by addr

    # ------------------------------------------------------------------
    # libc / ptrace plumbing
    # ------------------------------------------------------------------
    def _ptrace(self, request, pid, addr, data):
        res = self._libc.ptrace(request, ctypes.c_uint(pid), addr, data)
        if res == -1:
            errno = ctypes.get_errno()
            return errno
        return 0

    def _peek_word(self, addr: int) -> int | None:
        caddr = ctypes.c_void_p(addr)
        buf = ctypes.c_long()
        res = self._libc.ptrace(
            PTRACE_PEEKTEXT, ctypes.c_uint(self.pid), caddr, ctypes.byref(buf)
        )
        if res == -1:
            return None
        return buf.value & 0xFFFFFFFFFFFFFFFF

    def _poke_word(self, addr: int, word: int) -> bool:
        return self._ptrace(PTRACE_POKETEXT, self.pid, ctypes.c_void_p(addr), word) == 0

    def _getregs(self) -> ctypes.Structure | None:
        if self._arch == "x86_64":
            regs = _UserRegsX86_64()
        elif self._arch == "aarch64":
            regs = _UserPtRegsAarch64()
        else:
            return None
        iov = _IOVec(
            ctypes.cast(ctypes.byref(regs), ctypes.c_void_p), ctypes.sizeof(regs)
        )
        if (
            self._ptrace(PTRACE_GETREGSET, self.pid, NT_PRSTATUS, ctypes.byref(iov))
            != 0
        ):
            return None
        return regs

    def _continue(self) -> int:
        """PTRACE_CONT; returns the waitpid status for the next stop."""
        if self._ptrace(PTRACE_CONT, self.pid, 0, 0) != 0:
            return -1
        return self._wait()

    def _step(self) -> int:
        if self._ptrace(PTRACE_SINGLESTEP, self.pid, 0, 0) != 0:
            return -1
        return self._wait()

    def _wait(self) -> int:
        while True:
            pid, status = os.waitpid(self.pid, os.WUNTRACED | os.WCONTINUED)
            if pid == self.pid:
                return status

    # ------------------------------------------------------------------
    # ELF + process setup
    # ------------------------------------------------------------------
    def _load_symbols(self, binary: str):
        syms = _parse_elf_symbols(binary)
        self._symbols = {
            name: value for name, value in syms.items() if name.startswith("cpdbd_")
        }
        self._node_addr = self._symbols.get("cpdbd_node", 0)

    def _compute_bias(self):
        # first mapping with file offset 0 -> its start, minus the ELF
        # p_vaddr of the offset-0 load segment (0 for PIE ET_DYN).
        try:
            with open(f"/proc/{self.pid}/maps") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) < 5:
                        continue
                    off = int(parts[2], 16)
                    if off == 0:
                        lo = int(parts[0].split("-")[0], 16)
                        self._bias = lo - _first_load_vaddr(self.binary_path)
                        return
            self._bias = 0
        except OSError:
            self._bias = 0

    def attach(self, binary, argv=None, env=None, cwd=None):
        import sys

        self.binary_path = os.path.abspath(binary)
        self._arch = _detect_arch(self.binary_path, sys.platform)
        self._load_symbols(self.binary_path)
        self.pid = self._spawn(self.binary_path, argv or [], cwd)
        self._compute_bias()
        # re-resolve to runtime addresses after knowing the bias
        self._node_addr = self._symbols.get("cpdbd_node", 0) + self._bias
        self.process = BackendProcess(pid=self.pid, path=self.binary_path)
        self.state = TargetState.STOPPED

    def _spawn(self, binary: str, argv: list, cwd) -> int:
        pid = os.fork()
        if pid == 0:
            try:
                self._libc.ptrace(PTRACE_TRACEME, 0, None, None)
                if cwd:
                    os.chdir(cwd)
                os.execv(binary, [binary] + argv)
            except BaseException:
                os._exit(127)
        status = self._wait()
        # the execve stop (SIGTRAP under TRACEME) must be the first stop
        if not os.WIFSTOPPED(status) or os.WSTOPSIG(status) != _SIGTRAP:
            os.kill(pid, 9)
            os.waitpid(pid, 0)
            raise ConnectionError("child did not stop under ptrace after exec")
        return pid

    # ------------------------------------------------------------------
    # backend interface
    # ------------------------------------------------------------------
    def run(self, timeout: float = 60.0) -> BackendStop:
        """We are already stopped right after exec; just continue."""
        return self.continue_run(timeout=timeout)

    def continue_run(
        self, state=None, *, timeout: float = 60.0, hint: bool = False
    ) -> BackendStop:
        self.state = TargetState.RUNNING
        deadline = time.time() + timeout
        status = state or self._continue()
        while True:
            if status == -1:
                self.state = TargetState.STOPPED
                return BackendStop(reason=StopReason.INTERRUPT)
            if os.WIFEXITED(status):
                code = os.WEXITSTATUS(status)
                self.process.mark_exited(code)
                self.state = TargetState.EXITED
                return BackendStop(reason=StopReason.EXIT, address=code)
            if os.WIFSIGNALED(status):
                sig = os.WTERMSIG(status)
                self.state = TargetState.EXITED
                return BackendStop(reason=StopReason.SIGNAL, address=sig)
            if os.WIFSTOPPED(status):
                sig = os.WSTOPSIG(status)
                if sig == _SIGTRAP:
                    stop = self._handle_trap()
                    if stop is not None:
                        return stop
                    status = self._continue()  # unrelated trap -> keep running
                else:
                    stop = self._handle_signal(sig)
                    if stop is not None:
                        self.state = TargetState.STOPPED
                        return stop
                    status = self._continue()
            else:
                status = self._continue()
            if time.time() > deadline:
                self.state = TargetState.STOPPED
                return BackendStop(reason=StopReason.INTERRUPT)

    def _handle_trap(self) -> BackendStop | None:
        regs = self._getregs()
        if regs is None:
            return None
        pc = _reg(regs, _PC_REGS)
        hit = None
        for off in (1, 4, 0):
            cand = pc - off
            if cand in self._bps:
                hit = cand
                break
        if hit is None:
            return None  # not our breakpoint (e.g. SIGTRAP from raise())
        bp = self._bps[hit]
        # restore, single-step the original instruction, re-insert
        self._remove_trap(hit)
        st = self._step()
        self._insert_trap(hit, bp["orig"])
        # The single-step may itself hit another of our tracers - that SIGTRAP
        # is handled on the next continue_run()/loop iteration by the caller.
        if os.WIFEXITED(st):
            code = os.WEXITSTATUS(st)
            self.process.mark_exited(code)
            self.state = TargetState.EXITED
            return BackendStop(reason=StopReason.EXIT, address=code)
        nid = self._read_node()
        self.state = TargetState.STOPPED
        return BackendStop(reason=StopReason.BREAKPOINT, nid=nid, pc=pc)

    def _handle_signal(self, sig: int) -> BackendStop | None:
        nid = self._read_node()
        pc = self._reg_pc()
        stop = BackendStop(reason=StopReason.SIGNAL, nid=nid, pc=pc, address=sig)
        self.state = TargetState.STOPPED
        return stop

    def set_breakpoint(self, bp, session=None) -> list:
        sym = bp_symbol(bp)
        link = self._symbols.get(sym)
        if link is None:
            return []
        addr = link + self._bias
        self._reflect.setdefault(addr, []).append(bp)
        self._insert_trap(addr, orig=None)
        return [addr]

    def _insert_trap(self, addr: int, orig: int | None):
        if addr in self._bps:
            return
        word = self._peek_word(addr)
        if word is None:
            return
        if orig is None:
            orig = word
        if self._arch == "x86_64":
            trap_word = (word & ~0xFF) | 0xCC
            length = 1
        else:  # aarch64: brk #0 at the first 4 bytes
            trap_word = (word & 0xFFFFFFFF00000000) | 0xD4200000
            length = 4
        if self._poke_word(addr, trap_word):
            self._bps[addr] = {
                "orig": orig,
                "trap": trap_word,
                "length": length,
                "enabled": True,
            }

    def _remove_trap(self, addr: int):
        bp = self._bps.pop(addr, None)
        if bp is None:
            return
        self._poke_word(addr, bp["orig"])

    def remove_breakpoint(self, bp):
        ids = list(getattr(bp, "native_ids", []) or [])
        if ids:  # source bps arm native traps through temp objects -> addr list
            for addr in ids:
                self._remove_trap(addr)
                self._reflect.pop(addr, None)
            return
        sym = bp_symbol(bp)
        link = self._symbols.get(sym)
        if link is None:
            return
        addr = link + self._bias
        refs = self._reflect.get(addr, [])
        if bp in refs:
            refs.remove(bp)
        if not refs:
            self._remove_trap(addr)
            self._reflect.pop(addr, None)

    def interrupt(self):
        # SIGSTOP: the traced child re-stops; continue_run's waitpid loop
        # surfaces it through _handle_signal -> a SIGNAL BackendStop.
        os.kill(self.pid, signal.SIGSTOP)

    def break_execution(self):
        os.kill(self.pid, 2)  # SIGINT; traced child re-stops on it

    def detach(self):
        try:
            self._ptrace(PTRACE_DETACH, self.pid, 0, 0)
        except Exception:
            pass
        self.process = None

    def terminate(self):
        try:
            self._ptrace(PTRACE_KILL, self.pid, 0, 0)
            os.waitpid(self.pid, 0)
        except Exception:
            pass

    # ------------------------------------------------------------------
    # memory / registers / node
    # ------------------------------------------------------------------
    def read_memory(self, address: int, size: int) -> bytes:
        if size <= 0:
            return b""
        try:
            with open(f"/proc/{self.pid}/mem", "rb", buffering=0) as f:
                f.seek(address)
                return f.read(size)
        except OSError:
            return b""

    def read_register(self, name: str) -> int:
        regs = self._getregs()
        if regs is None:
            return 0
        return _reg(regs, {name.lower()})

    def _reg_pc(self) -> int:
        return self.read_register("pc") or self.read_register("rip")

    def read_node_nid(self) -> int:
        if not self._node_addr:
            return -1
        data = self.read_memory(self._node_addr, 4)
        if len(data) < 4:
            return -1
        return int.from_bytes(data[:4], "little", signed=False)


def _reg(regs, names) -> int:
    for name in names:
        val = getattr(regs, name, None)
        if val is not None:
            if isinstance(val, ctypes.Structure):
                return -1
            return int(val)
    for name in names:
        if name in ("pc",):
            return int(getattr(regs, "pc", 0) or getattr(regs, "rip", 0))
    return 0


def _detect_arch(binary: str, platform: str) -> str:
    if platform != "linux":
        return platform
    with open(binary, "rb") as f:
        head = f.read(20)
    if len(head) >= 19 and head[:4] == b"\x7fELF":
        if head[18] == 0x3E:  # EM_X86_64
            return "x86_64"
        if head[18] == 0xB7:  # EM_AARCH64
            return "aarch64"
    raise ConnectionError(f"unsupported ELF {binary!r}")


def _first_load_vaddr(binary: str) -> int:
    try:
        with open(binary, "rb") as f:
            data = f.read()
    except OSError:
        return 0
    if data[:4] != b"\x7fELF":
        return 0
    e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
    e_phentsize = struct.unpack_from("<H", data, 0x36)[0]
    e_phnum = struct.unpack_from("<H", data, 0x38)[0]
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags = struct.unpack_from("<II", data, off)
        if p_type == 1:  # PT_LOAD
            p_offset, p_vaddr = struct.unpack_from("<QQ", data, off + 8)
            return p_vaddr if p_offset == 0 else 0
    return 0


def _parse_elf_symbols(binary: str) -> dict[str, int]:
    """Read .symtab (fallback .dynsym) from an ELF64 file into name->st_value.

    indepently testable on any host (needs only ``struct``).
    """
    try:
        with open(binary, "rb") as f:
            data = f.read()
    except OSError:
        return {}
    return _parse_elf_bytes(data)


def _parse_elf_bytes(data: bytes) -> dict[str, int]:
    """Symbol table parsing over raw ELF64 bytes (no file I/O)."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return {}
    ei_class = data[4]
    if ei_class != 2:  # ELFCLASS64
        return {}
    if data[5] == 1:
        endian = "<"
    elif data[5] == 2:
        endian = ">"
    else:
        return {}
    if endian == "<":
        (e_shoff,) = struct.unpack_from("<Q", data, 0x28)
        (e_shentsize,) = struct.unpack_from("<H", data, 0x3A)
        (e_shnum,) = struct.unpack_from("<H", data, 0x3C)
        (e_shstrndx,) = struct.unpack_from("<H", data, 0x3E)
    else:
        (e_shoff,) = struct.unpack_from(">Q", data, 0x28)
        (e_shentsize,) = struct.unpack_from(">H", data, 0x3A)
        (e_shnum,) = struct.unpack_from(">H", data, 0x3C)
        (e_shstrndx,) = struct.unpack_from(">H", data, 0x3E)
    if not e_shoff:
        return {}
    if not 0 <= e_shstrndx < e_shnum:
        return {}

    def _section(i):
        o = e_shoff + i * e_shentsize
        if o < 0 or o + 64 > len(data):
            return None
        fmt = f"{endian}IIQQQQIIQQ"
        try:
            (
                sh_name,
                sh_type,
                sh_flags,
                sh_addr,
                sh_offset,
                sh_size,
                sh_link,
                sh_info,
                _align,
                sh_entsize,
            ) = struct.unpack_from(fmt, data, o)
        except struct.error:
            return None
        return {
            "name": sh_name,
            "type": sh_type,
            "addr": sh_addr,
            "offset": sh_offset,
            "size": sh_size,
            "link": sh_link,
            "entsize": sh_entsize or 24,
        }

    # section names
    shstr = _section(e_shstrndx)
    if shstr is None:
        return {}
    sec_names = []
    for i in range(e_shnum):
        s = _section(i)
        name_off = s["name"] if s else 0
        if s is not None and shstr["offset"] + name_off < len(data):
            end = data.find(b"\x00", shstr["offset"] + name_off)
            sec_names.append(
                data[shstr["offset"] + name_off : end].decode("ascii", "replace")
            )
        else:
            sec_names.append("")

    def _symtab_sections():
        for i, n in enumerate(sec_names):
            if n == ".symtab":
                yield _section(i)
            elif n == ".dynsym":
                yield _section(i)

    out: dict[str, int] = {}
    for sec in _symtab_sections():
        if sec is None:
            continue
        entsize = sec["entsize"] or 24
        strsec = _section(sec["link"])
        if strsec is None:
            continue
        strtab = data[strsec["offset"] : strsec["offset"] + strsec["size"]]
        for off in range(sec["offset"], sec["offset"] + sec["size"], entsize):
            if off + 24 > len(data):
                break
            st_name, st_info, st_other, st_shndx = struct.unpack_from(
                f"{endian}IBBH", data, off
            )
            st_value, st_size = struct.unpack_from(f"{endian}QQ", data, off + 8)
            if st_name and st_name < len(strtab):
                end = strtab.find(b"\x00", st_name)
                nm = strtab[st_name:end].decode("ascii", "replace")
                out.setdefault(nm, st_value)
        if ".symtab" in sec_names:
            break
    return out
