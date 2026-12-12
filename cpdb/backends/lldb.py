"""lldb-based debug backend.

Drives ``lldb`` as a persistent subprocess over a pseudo-terminal (verified
working on macOS arm64 where there is no usable ``lldb`` Python module). lldb
does not print the ``(lldb) `` prompt when stdout is a plain pipe (it only
*echoes* commands with that prefix), which forced every command to wait out a
full quiet gap (≈300 ms each). Under a PTY the trailing ``(lldb) `` prompt is
printed after every response, so commands complete in a few milliseconds; the
quiet-gap logic remains only as a fallback.

The stop target of interest is a ``cpdbd_t_<nid>`` tracer symbol. At every
stop the current step node id is read back from the ``cpdbd_node`` global (a
plain ``i32`` the instrumented emitter stores into before calling the
tracer), so stop mapping and stepping work without any DWARF support.
"""

from __future__ import annotations

import os
import pty
import re
import select
import signal
import subprocess
import sys
import tempfile
import time

try:  # POSIX-only; the lldb backend only runs on macOS/Linux
    import pty
    import termios
except Exception:  # pragma: no cover - non-POSIX
    pty = None
    termios = None

from cpdb.model import OutputEvent, StopReason, TargetState

from .base import BackendProcess, BackendStop, DebugBackend, bp_symbol

_PROMPT = b"(lldb) "

_STOPPED_RE = re.compile(rb"stop reason\s*=\s*([^\r\n]+)")
_EXITED_RE = re.compile(rb"Process \d+ exited with status = (\d+)")
_EXITED2_RE = re.compile(rb"inferior exited with status (\d+)")
_RUN_PID_RE = re.compile(rb"Process (\d+)")
_HEX_RE = re.compile(rb"0x[0-9a-fA-F]{1,16}")
_STOP_OR_EXIT_RE = re.compile(rb"stopped|stop reason|exited( with status| without a status)")
_PX_VALUE_RE = re.compile(rb"\(long\)\s+0x([0-9a-fA-F]+)")
_BP_SET_RE = re.compile(rb"Breakpoint \d+")
_FRAME_RE = re.compile(rb"frame #\d+")

# Diagnostic fragments lldb echoes while handling OUR internal commands
# (p/x, memory read, breakpoint set/delete, stop reporting). Program output
# is short, plain text; anything matching one of these tokens is never shown
# in the user-facing console.
_OUTPUT_NOISE_RE = re.compile(
    r"bytes written to"
    r"|\(void \*\*\)"
    r"|[0-9a-f]+\s*<\+[0-9a-f]+>:"
    r"|cpdbd_t_\d"
    r"|frame\s*#\d+:"
    r"|stop reason\s*="
    r"|Target\s+\d+: \(.*\) stopped"
    r"|pc\s*="
    r"|\(long\)\s+0x"
    r"|breakpoints? (set|deleted|disabled|listed)"
    r"|Process \d* exited with status"
    r"|exited with status \d+"
    r"|error:"
    r"|warning:"
    r"|\*\s+thread #"
    r"|^\s+\d+\s+<\+"
    r"|`[0-9a-zA-Z_.]+:$"
    r"| lldb]$"
)


class LLDBBackend(DebugBackend):
    name = "lldb"

    def __init__(self):
        super().__init__()
        self.proc = None
        self._master: int | None = None  # PTY master fd when available
        self._slave: int | None = None  # PTY slave fd, kept to control termios
        self._pending_output: list[str] = []
        self._bp_symbols: dict[int, str] = {}
        self._bp_native: dict[int, list[int]] = {}
        self.raw_tail = ""
        self._await_inp = False
        self._in_file: str | None = None  # inferior stdin file (lldb input-path)

    # -- subprocess plumbing ----------------------------------------------
    def _spawn(self, binary):
        self._master = None
        if pty is not None:
            try:
                self._spawn_pty(binary)
                self._read_until(2.0)  # swallow the banner
                return
            except Exception:
                self._master = None
                if self.proc is not None:
                    try:
                        self.proc.kill()
                    except Exception:
                        pass
                    self.proc = None
        self.proc = subprocess.Popen(
            ["lldb", binary],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        self._read_until(2.0)  # swallow the banner

    def _spawn_pty(self, binary):
        """Spawn lldb under a PTY so it prints the trailing ``(lldb) `` prompt.

        lldb only emits its prompt when the controlling terminal is a TTY;
        with it we can treat the prompt as the exact end-of-response marker
        instead of waiting out a quiet gap.
        """
        master, slave = pty.openpty()
        try:
            attrs = termios.tcgetattr(slave)
            # keep input line-buffered (ICANON) but stop the line discipline
            # echoing our keystrokes or mangling LF -> CRLF in lldb output
            attrs[3] &= ~(termios.ECHO | termios.ECHONL)
            attrs[1] &= ~termios.OPOST
            termios.tcsetattr(slave, termios.TCSANOW, attrs)
        except Exception:
            pass
        try:
            self.proc = subprocess.Popen(
                ["lldb", binary],
                stdin=slave,
                stdout=slave,
                stderr=subprocess.STDOUT,
                close_fds=True,
            )
        finally:
            self._slave = slave  # held open: termios control below
        self._master = master

    def _quiet_termios(self):
        """Re-apply ``~ECHO`` to the lldb slave side right before a write.

        lldb (via its line editor) turns terminal echo back on after startup,
        so every command we type gets echoed by the line discipline *before*
        lldb has processed it.  That echo pollutes the response read (it looks
        like data even though lldb is still busy), so the quiet-gap heuristic
        can fire prematurely.  With echo off, only genuine lldb response
        bytes reach our reader and the trailing prompt stays unambiguous.
        """
        if self._master is None or self._slave is None:
            return
        try:
            attrs = termios.tcgetattr(self._slave)
            attrs[3] &= ~(termios.ECHO | termios.ECHONL)
            termios.tcsetattr(self._slave, termios.TCSANOW, attrs)
        except Exception:
            pass

    def _pre_drain(self, fd: int):
        """Discard any bytes lldb already buffered before a command write.

        lldb's line editor occasionally redraws its ``(lldb) `` prompt while
        idle, leaving a stray prompt in the pty buffer after a previous read
        already consumed the real one.  If the next command is sent while that
        stray prompt is still pending, the following read would break on it
        immediately and swallow nothing of the command's own response, so the
        reply gets misattributed to a later read.  Draining before every write
        resets the boundary: nothing in the pty can be a response to a command
        we have not sent yet.
        """
        if self._master is None:
            return
        try:
            while select.select([fd], [], [], 0)[0]:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
        except OSError:
            pass

    def _write(self, data: bytes):
        fd = self._master
        if fd is not None:
            self._pre_drain(fd)
            self._quiet_termios()
            os.write(fd, data)
            return
        self.proc.stdin.write(data)
        self.proc.stdin.flush()

    def send(self, cmd: str, timeout: float = 15.0, marker=None) -> str:
        if self.proc is None or self.proc.poll() is not None:
            raise ConnectionError("lldb is not running")
        self._write((cmd + "\n").encode())
        return self._read_until(timeout, marker=marker)

    def _read_until(
        self,
        timeout: float,
        want_stop: bool = False,
        hint: bool = False,
        marker=None,
    ) -> str:
        """Read lldb output until the output goes quiet.

        Under the PTY the trailing ``(lldb) `` prompt is lldb's idle marker,
        so a response is normally complete the moment the buffer ends with the
        prompt.  lldb's line editor occasionally redraws that prompt as
        asynchronous output arrives, so a *stale* prompt (belonging to the
        previous command) can sit in the buffer ahead of the current command's
        real reply; breaking on it would swallow the reply and misattribute
        it to the next read.  To be safe, a prompt only counts as
        end-of-response when the buffer also carries ``marker`` (the expected
        content of the current command, e.g. "Breakpoint N" or a stop/exit
        line); without the marker, keep reading through the stale block.
        Plain commands (no rigorous marker, e.g. ``detach``) still fall back
        to the quiet-gap heuristic of the pipe mode.
        """
        buf = b""
        deadline = time.time() + timeout
        last_data = time.time()
        fd = self._master
        if fd is None:
            fd = self.proc.stdout.fileno() if self.proc is not None else None

        def done():
            if not buf.endswith(_PROMPT):
                return False
            if marker is None:
                return True
            return marker.search(buf) is not None

        while time.time() < deadline:
            if done():
                break
            r, _, _ = select.select([fd], [], [], 0.1)
            if r:
                try:
                    chunk = os.read(fd, 65536)
                except OSError:
                    break  # ptty closed (lldb exited)
                if not chunk:
                    break
                buf += chunk
                last_data = time.time()
                self._await_inp = False
                if done():
                    break
                continue
            quiet = time.time() - last_data
            if want_stop and quiet >= 0.35:
                if self._maybe_feed_input():
                    last_data = time.time()
                elif hint and not self._await_inp and quiet >= 1.0:
                    self._await_inp = True
                    self.emit(
                        OutputEvent(
                            stream="hint",
                            text="[program seems stalled — if it is reading "
                            "input, send a line in the Input box]\n",
                        )
                    )
                continue
            # Keep waiting for the prompt (with the marker) rather than
            # quiet-breaking mid-banner; only fall back to quiet when no
            # prompt is available at all (pipe mode) or the inferior exited.
            if not buf:
                continue
            if quiet < 0.30:
                continue
            if want_stop:
                if _EXITED_RE.search(buf):
                    break
                if self._master is None and (
                    b"stopped" in buf or b"stop reason" in buf
                ):
                    break  # pipe mode: no prompt, stop marker + quiet = done
                continue
            if marker is not None and not marker.search(buf):
                continue  # stale block only; keep reading for the real reply
            break
        text = buf.decode(errors="replace")
        self.raw_tail = (self.raw_tail + text)[-65536:]
        self._collect_output(text)
        return text

    def _maybe_feed_input(self) -> bool:
        """Give queued session input to the running inferior; return True if
        anything was written."""
        feeder = self.input_feeder
        if feeder is None:
            return False
        try:
            data = feeder.drain_input()
        except Exception:
            return False
        if data:
            self._write_inferior_input(data)
            return True
        return False

    # -- inferior stdin (dedicated file, not lldb's command tty) -----------
    def _setup_input_fifo(self):
        """Redirect the inferior's stdin to a regular file we own.

        lldb/debugserver pick `target.input-path` up once, at launch.  A FIFO
        is unusable here: debugserver's blocked reader eats bytes written
        while the process is stopped (the whole CLI `--input` flow hangs for
        the full continue timeout and only "unblocks" when a stray command
        happens to piggy-back through the shared PTY).  A plain file is
        consumed deterministically and instantly.  Queued program input is
        appended to it right before each `run`/`continue`; the inferior's own
        read offset means reads see whatever we had flushed up to that point.
        (Consequence: `input()` at EOF returns its EOF default instead of
        blocking forever — the old blocked-read hint no longer applies and
        nothing ever stalls.)
        """
        if self.proc is None or self._in_file is not None:
            return
        try:
            fifo = os.path.join(tempfile.mkdtemp(prefix="cpdb-stdin-"), "in.txt")
            with open(fifo, "w"):
                pass
            # Apply before the first `run`; plumbing is created per launch.
            self.send(f"settings set target.input-path {fifo}", timeout=5)
            self._in_file = fifo
        except Exception:
            self._in_file = None

    def _write_inferior_input(self, data: str):
        """Append program input bytes to the inferior's stdin file."""
        if not data or not self._in_file:
            return
        try:
            with open(self._in_file, "a") as f:
                f.write(data)
        except OSError:
            pass  # inferior gone

    def _flush_input_queue(self):
        """Write whatever program input is queued (but unsent) into stdin
        right before the inferior is resumed; the process then either reads
        it, or ignores it if already past the read."""
        feeder = self.input_feeder
        if feeder is None or not self._in_file:
            return
        try:
            data = feeder.drain_input()
        except Exception:
            return
        if data:
            self._write_inferior_input(data)

    def _finish_input_fifo(self):
        if self._in_file is not None:
            try:
                os.unlink(self._in_file)
            except OSError:
                pass
            self._in_file = None

    def _collect_output(self, text: str):
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith(
                (
                    "(lldb)",
                    "target create",
                    "Current executable",
                    "Breakpoint ",
                    "breakpoint",
                    "Process ",
                    "Executable",
                    "memory read",
                    "   ",
                )
            ):
                continue
            if _OUTPUT_NOISE_RE.search(s):
                continue
            self._pending_output.append(s)
            self.emit(OutputEvent(stream="stdout", text=s + "\n"))

    def drain_output(self) -> list[str]:
        out, self._pending_output = self._pending_output, []
        return out

    # -- backend interface ------------------------------------------------
    def attach(self, binary, argv=None, env=None, cwd=None):
        if argv:
            binary = f"{binary} {' '.join(argv)}"
        self._spawn(binary)
        self.process = BackendProcess(pid=0, path=binary)
        self.state = TargetState.STOPPED
        self._setup_input_fifo()

    def run(self, timeout: float = 60.0) -> BackendStop:
        if self.proc is None or self.proc.poll() is not None:
            raise ConnectionError("lldb is not running")
        self.state = TargetState.RUNNING
        self._await_inp = False
        self._flush_input_queue()
        self._write(b"run\n")
        out = self._read_until(timeout, want_stop=True, marker=_STOP_OR_EXIT_RE)
        m = _RUN_PID_RE.search(out.encode(errors="replace"))
        if m and self.process is not None:
            self.process.pid = int(m.group(1))
        return self.classify_stop(out)

    def set_breakpoint(self, bp, session=None) -> list:
        sym = bp_symbol(bp)
        out = self.send(f"breakpoint set --name {sym}", marker=_BP_SET_RE)
        self._bp_symbols[bp.bp_id] = sym
        m = re.search(r"Breakpoint (\d+):", out)
        ids = [int(m.group(1))] if m else []
        self._bp_native[bp.bp_id] = ids
        return ids

    def remove_breakpoint(self, bp):
        ids = self._bp_native.pop(bp.bp_id, None)
        if not ids:
            # Source breakpoints arm native traps through temp AST-bp objects,
            # so the ids live on bp.native_ids, not under bp.bp_id.
            ids = list(getattr(bp, "native_ids", []) or [])
        self._bp_symbols.pop(bp.bp_id, None)
        for nid in ids:
            self.send(f"breakpoint delete {nid}", timeout=5)

    def continue_run(
        self, state=None, *, timeout: float = 60.0, hint: bool = False
    ) -> BackendStop:
        if self.proc is None or self.proc.poll() is not None:
            raise ConnectionError("lldb is not running")
        self.state = TargetState.RUNNING
        self._await_inp = False
        self._flush_input_queue()
        self._write(b"continue\n")
        out = self._read_until(timeout, want_stop=True, hint=hint, marker=_STOP_OR_EXIT_RE)
        m = _RUN_PID_RE.search(out.encode(errors="replace"))
        if m and self.process is not None:
            self.process.pid = int(m.group(1))
        stop = self.classify_stop(out)
        self._emit_stop(stop)
        return stop

    def read_backtrace(self) -> list[str]:
        if self.state != TargetState.STOPPED:
            return []
        try:
            out = self.send("thread backtrace", timeout=8, marker=_FRAME_RE)
        except Exception:
            return []
        return [ln for ln in out.splitlines() if "frame #" in ln]

    def break_execution(self):
        self.send("process interrupt", timeout=5)

    def interrupt(self):
        """Non-blocking pause: signal the inferior without reading.

        The blocked ``continue_run`` read-loop owns the output side, so this
        only sends the stop: SIGSTOP the inferior pid (that is what
        debugserver/lldb turn into the pause banner). Writing ``process
        interrupt`` into the pty is deliberately NOT used here: while a
        ``continue`` is executing, lldb is busy and any command bytes sit in
        its line buffer until the current command finishes (they can also
        ECHO back into the read loop). Only the pipe mode (proc.stdin, no
        master pty) keeps the write fallback."""
        if self.proc is None or self.proc.poll() is not None:
            return
        pid = getattr(getattr(self, "process", None), "pid", None)
        if pid:
            try:
                os.kill(pid, signal.SIGSTOP)
                return
            except (OSError, PermissionError, ProcessLookupError):
                pass
        try:
            if self._master is None and self.proc.stdin is not None:
                self.proc.stdin.write(b"process interrupt\n")
                self.proc.stdin.flush()
        except OSError:
            pass

    def detach(self):
        try:
            self.send("detach", timeout=5)
        except Exception:
            pass
        self._teardown()

    def terminate(self):
        try:
            self.send("process kill", timeout=5)
        except Exception:
            pass
        self._teardown()

    def read_memory(self, address: int, size: int) -> bytes:
        fd, path = tempfile.mkstemp()
        os.close(fd)
        try:
            self.send(
                f"memory read --force --binary --size 1 --count {size} "
                f"--outfile {path} 0x{address:x}",
                timeout=15,
            )
            with open(path, "rb") as f:
                return f.read()
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass

    def read_register(self, name: str) -> int:
        out = self.send(f"register read {name}", marker=re.compile(rb"%s\s*=" % name.encode()))
        for line in out.splitlines():
            line = line.strip()
            if not line.lower().startswith(name.lower()):
                continue
            m = re.search(r"0x[0-9a-fA-F]+", line)
            if m:
                return int(m.group(0), 16)
        return 0

    def read_symbol_address(self, name: str) -> int:
        """Resolve a global/function symbol to its runtime address."""
        try:
            out = self.send(f"p/x &{name}", timeout=5)
        except Exception:
            return 0
        for line in out.splitlines():
            m = re.search(r"0x[0-9a-fA-F]+", line.strip())
            if m:
                return int(m.group(0), 16)
        return 0

    def read_node_nid(self) -> int:
        """Read the last entered step nid from the `cpdbd_node` global."""
        for attempt in range(2):
            try:
                out = self.send("p/x (long)cpdbd_node", timeout=5, marker=_PX_VALUE_RE)
            except Exception:
                return -1
            for line in out.splitlines():
                m = _PX_VALUE_RE.search(line.encode(errors="replace"))
                if m:
                    return int(m.group(1), 16)
            if attempt == 0:
                time.sleep(0.25)
        return -1

    def read_expr_value(self):
        """(nid, value[, seq]) of the last valued expression, or None.

        `cpdbd_val_nid`/`cpdbd_val` only exist in binaries cpdb built with
        the value-tracing hook active; probing a binary without them yields an
        lldb error and a prompt, which we read with no marker (prompt-bounded,
        no stall). `cpdbd_val_seq` is newer: older binaries fall back to the
        2-tuple form.
        """
        try:
            nid_out = self.send("p/x (long)cpdbd_val_nid", timeout=5)
            val_out = self.send("p/x (long)cpdbd_val", timeout=5)
        except Exception:
            return None
        try:
            seq_out = self.send("p/x (long)cpdbd_val_seq", timeout=5)
        except Exception:
            seq_out = ""

        def parse(out):
            for line in (out or "").splitlines():
                m = _PX_VALUE_RE.search(line.encode(errors="replace"))
                if m:
                    return int(m.group(1), 16)
            return None

        nid = parse(nid_out)
        if nid is None:
            return None
        val = parse(val_out)
        if val is None:
            return None
        seq = parse(seq_out)
        return (nid, val) if seq is None else (nid, val, seq)

    # -- stop analysis ----------------------------------------------------
    def classify_stop(self, out: str, read_nid: bool = True) -> BackendStop:
        text = out.encode(errors="replace")
        m = _EXITED_RE.search(text) or _EXITED2_RE.search(text)
        if m:
            self.state = TargetState.EXITED
            return BackendStop(reason=StopReason.EXIT, address=int(m.group(1)))
        if "exited" in out and "stopped" not in out:
            self.state = TargetState.EXITED
            return BackendStop(reason=StopReason.EXIT, address=0)
        if "stopped" in out or "stop reason" in out:
            ms = _STOPPED_RE.search(text)
            reason_txt = ms.group(1).decode() if ms else ""
            is_bp = "breakpoint" in reason_txt or "tracer" in reason_txt
            nid = self.read_node_nid() if read_nid else -1
            self.state = TargetState.STOPPED
            return BackendStop(
                reason=StopReason.BREAKPOINT if is_bp else StopReason.SIGNAL,
                nid=nid,
                pc=self.read_register("pc") if read_nid else 0,
            )
        if "exited" in out or self.proc is not None and self.proc.poll() is not None:
            self.state = TargetState.EXITED
            return BackendStop(reason=StopReason.EXIT, address=0)
        self.state = TargetState.STOPPED
        return BackendStop(reason=StopReason.UNKNOWN, nid=self.read_node_nid())

    def _emit_stop(self, stop: BackendStop):
        if stop.reason == StopReason.EXIT:
            ev = OutputEvent(
                stream="exit", text=f"Process exited with status {stop.address or 0}"
            )
        else:
            ev = self._mk_stop_event(stop)
        self.emit(ev)

    def _teardown(self):
        self._finish_input_fifo()
        if self._master is not None:
            try:
                os.close(self._master)
            except Exception:
                pass
            self._master = None
        if self._slave is not None:
            try:
                os.close(self._slave)
            except Exception:
                pass
            self._slave = None
        if self.proc is None:
            return
        try:
            if self.proc.stdin is not None:
                self.proc.stdin.close()
        except Exception:
            pass
        try:
            self.proc.wait(timeout=3)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass
        self.proc = None

    def __del__(self):
        try:
            self._teardown()
        except Exception:
            pass
