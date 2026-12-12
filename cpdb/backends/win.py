"""Windows Debug-API backend (ctypes).

A real driver on top of ``CreateProcess(DEBUG_ONLY_THIS_PROCESS)``,
``WaitForDebugEvent`` / ``ContinueDebugEvent`` and ``ReadProcessMemory``:
launch, run-to-exit, output capture and termination are implemented so the
CLI/GUI process lifecycle works on Windows.

Breakpoints and single‐step (the ptrace/lldb tracer scheme) are NOT yet
implemented here: the tracer breakpoints need thread CONTEXT + single‐step
handling of the removed/reinserted trap, which is planned but untested.  Until
then stepping raises ``BackendError``; ``factory`` will swap this class out
once it is completed.  Everything here is structurally identical in spirit to
``PtraceBackend`` (the caller never notices which driver is active).
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes

from cpdb.model import StopReason, TargetState

from .base import BackendProcess, BackendStop, DebugBackend

# --- Win32 constants ------------------------------------------------------
DEBUG_PROCESS = 0x1
DEBUG_ONLY_THIS_PROCESS = 0x2
CREATE_NEW_CONSOLE = 0x10
CREATE_NO_WINDOW = 0x08000000
INFINITE = 0xFFFFFFFF
WAIT_OBJECT_0 = 0x0
WAIT_FAILED = 0xFFFFFFFF
DBG_EXCEPTION_NOT_HANDLED = 0x80010001
DBG_CONTINUE = 0x2
DBG_EXCEPTION_DEBUG_EVENT = 0x1
CREATE_PROCESS_DEBUG_EVENT = 0x3
EXIT_PROCESS_DEBUG_EVENT = 0x5
OUTPUT_DEBUG_STRING_EVENT = 0x8
LOAD_DLL_DEBUG_EVENT = 0x6
UNLOAD_DLL_DEBUG_EVENT = 0x7
EXIT_THREAD_DEBUG_EVENT = 0x4
CREATE_THREAD_DEBUG_EVENT = 0x2
EXCEPTION_BREAKPOINT = 0x80000003
EXCEPTION_SINGLE_STEP = 0x80000004


class _STARTUPINFO(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR),
        ("lpTitle", wintypes.LPWSTR),
        ("dwX", wintypes.DWORD),
        ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD),
        ("dwYSize", wintypes.DWORD),
        ("dwXCountChars", wintypes.DWORD),
        ("dwYCountChars", wintypes.DWORD),
        ("dwFillAttribute", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD),
        ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.POINTER(ctypes.c_byte)),
        ("hStdInput", wintypes.HANDLE),
        ("hStdOutput", wintypes.HANDLE),
        ("hStdError", wintypes.HANDLE),
    ]


class _PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", wintypes.HANDLE),
        ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
    ]


class _EXCEPTION_RECORD(ctypes.Structure):
    pass


_EXCEPTION_RECORD._fields_ = [
    ("ExceptionCode", wintypes.DWORD),
    ("ExceptionFlags", wintypes.DWORD),
    ("ExceptionRecord", ctypes.POINTER(_EXCEPTION_RECORD)),
    ("ExceptionAddress", wintypes.LPVOID),
    ("NumberParameters", wintypes.DWORD),
    ("ExceptionInformation", wintypes.LPVOID * 15),
]


class _EXCEPTION_DEBUG_INFO(ctypes.Structure):
    _fields_ = [
        ("ExceptionRecord", _EXCEPTION_RECORD),
        ("dwFirstChance", wintypes.DWORD),
    ]


class _CREATE_PROCESS_DEBUG_INFO(ctypes.Structure):
    _fields_ = [
        ("hFile", wintypes.HANDLE),
        ("hProcess", wintypes.HANDLE),
        ("hThread", wintypes.HANDLE),
        ("lpBaseOfImage", wintypes.LPVOID),
        ("dwDebugInfoFileOffset", wintypes.DWORD),
        ("nDebugInfoSize", wintypes.DWORD),
        ("lpThreadLocalBase", wintypes.LPVOID),
        ("lpStartAddress", wintypes.LPVOID),
        ("lpImageName", wintypes.LPVOID),
        ("fUnicode", wintypes.WORD),
    ]


class _DEBUG_STRING_INFO(ctypes.Structure):
    _fields_ = [
        ("lpDebugStringData", wintypes.LPVOID),
        ("fUnicode", wintypes.WORD),
        ("nDebugStringLength", wintypes.WORD),
    ]


class _OUTPUT_DEBUG_STRING_INFO(ctypes.Structure):
    _fields_ = [
        ("lpDebugStringData", wintypes.LPVOID),
        ("fUnicode", wintypes.WORD),
        ("nDebugStringLength", wintypes.WORD),
    ]


class _DEBUG_EVENT(ctypes.Structure):
    class _U(ctypes.Union):
        _fields_ = [
            ("Exception", _EXCEPTION_DEBUG_INFO),
            ("CreateProcessInfo", _CREATE_PROCESS_DEBUG_INFO),
            ("DebugString", _DEBUG_STRING_INFO),
        ]

    _anonymous_ = ("u",)
    _fields_ = [
        ("dwDebugEventCode", wintypes.DWORD),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
        ("u", _U),
    ]


class WindowsBackend(DebugBackend):
    """Win32 Debug-API process lifecycle driver (breakpoints pending)."""

    name = "win"

    def __init__(self):
        super().__init__()
        self._kernel32 = None
        self._hprocess = None
        self._hthread = None
        self.pid = 0
        self.binary_path = ""

    # -- helpers --------------------------------------------------------
    def _win(self):
        if self._kernel32 is None:
            self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        return self._kernel32

    def attach(self, binary, argv=None, env=None, cwd=None):
        self.binary_path = os_path(binary)
        args = self.binary_path
        if argv:
            args += " " + " ".join(str(a) for a in argv)
        si = _STARTUPINFO()
        si.cb = ctypes.sizeof(_STARTUPINFO)
        pi = _PROCESS_INFORMATION()
        ok = self._win().CreateProcessW(
            self.binary_path,
            args,
            None,
            None,
            False,
            DEBUG_ONLY_THIS_PROCESS | CREATE_NEW_CONSOLE,
            None,
            cwd or None,
            ctypes.byref(si),
            ctypes.byref(pi),
        )
        if not ok:
            raise ConnectionError("CreateProcess failed")
        self._hprocess = pi.hProcess
        self._hthread = pi.hThread
        self.pid = pi.dwProcessId
        self.process = BackendProcess(pid=self.pid, path=self.binary_path)
        self.state = TargetState.STOPPED

    def run(self, timeout: float = 60.0) -> BackendStop:
        return self.continue_run(timeout=timeout)

    def continue_run(
        self, state=None, *, timeout: float = 60.0, hint: bool = False
    ) -> BackendStop:
        """Pump WaitForDebugEvent until the process exits (or a breakpoint
        once the trap machinery lands)."""
        while True:
            ev = _DEBUG_EVENT()
            if not self._win().WaitForDebugEvent(ctypes.byref(ev), 500):
                continue
            code = ev.dwDebugEventCode
            if code == EXIT_PROCESS_DEBUG_EVENT:
                self._win().ContinueDebugEvent(
                    ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE
                )
                self.process.mark_exited(0)
                self.state = TargetState.EXITED
                return BackendStop(reason=StopReason.EXIT, address=0)
            if code == OUTPUT_DEBUG_STRING_EVENT:
                self._capture_output(ev)
                self._win().ContinueDebugEvent(
                    ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE
                )
                continue
            if code == CREATE_PROCESS_DEBUG_EVENT:
                self._hprocess = ev.CreateProcessInfo.hProcess
                self._win().ContinueDebugEvent(
                    ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE
                )
                continue
            if code == EXCEPTION_DEBUG_EVENT:
                ex = ev.Exception.ExceptionRecord.ExceptionCode
                if ex in (EXCEPTION_BREAKPOINT, EXCEPTION_SINGLE_STEP):
                    # debugger injection points (loader bp etc.) - keep pumping
                    self._win().ContinueDebugEvent(
                        ev.dwProcessId, ev.dwThreadId, DBG_EXCEPTION_NOT_HANDLED
                    )
                    continue
                # any other exception -> stop and report
                self.state = TargetState.STOPPED
                self._win().ContinueDebugEvent(
                    ev.dwProcessId, ev.dwThreadId, DBG_EXCEPTION_NOT_HANDLED
                )
                return BackendStop(
                    reason=StopReason.SIGNAL,
                    nid=-1,
                    address=ex,
                    pc=_ptr(ev.Exception.ExceptionRecord.ExceptionAddress),
                )
            # everyone else (dll/thread events) passes through
            self._win().ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE)

    def _capture_output(self, ev):
        data = ev.DebugString.lpDebugStringData
        n = ev.DebugString.nDebugStringLength
        if not data or not n:
            return
        try:
            buf = ctypes.create_string_buffer(n + 1)
            self._win().ReadProcessMemory(self._hprocess, data, buf, n, None)
            text = buf.value.decode("utf-8", "replace")
        except Exception:
            return
        if text:
            self.emit(_make_output(text))

    def break_execution(self):
        self._win().DebugBreakProcess(self._hprocess)

    def detach(self):
        self._teardown()

    def terminate(self):
        self._win().TerminateProcess(self._hprocess, 0)
        self._teardown()

    def _teardown(self):
        if self._hprocess:
            self._win().CloseHandle(self._hprocess)
            self._hprocess = None
        if self._hthread:
            self._win().CloseHandle(self._hthread)
            self._hthread = None

    # ------------------------------------------------------------------
    # not yet implemented on Windows (tracer breakpoints)
    # ------------------------------------------------------------------
    def read_memory(self, address, size) -> bytes:
        if not address or size <= 0:
            return b""
        buf = ctypes.create_string_buffer(size)
        got = wintypes.SIZE_T(0)
        if not self._win().ReadProcessMemory(
            self._hprocess, address, buf, size, ctypes.byref(got)
        ):
            return b""
        return buf.raw[: got.value]

    def read_register(self, name) -> int:
        raise NotImplementedError(
            "read_register: Windows backend needs CONTEXT handling"
        )

    def read_node_nid(self) -> int:
        raise NotImplementedError(
            "read_node_nid: Windows backend needs cpdbd_node lookup"
        )

    def set_breakpoint(self, bp, session=None) -> list:
        raise NotImplementedError(
            "breakpoints: Windows tracer scheme not implemented yet; use the lldb (macOS) "
            "or ptrace (Linux) backend"
        )

    def remove_breakpoint(self, bp):
        raise NotImplementedError("breakpoints: not implemented on Windows yet")


def _ptr(p) -> int:
    return int(ctypes.cast(p, ctypes.c_void_p).value or 0) if p else 0


def os_path(p) -> str:
    import os

    return os.path.abspath(p)


def _make_output(text: str):
    from cpdb.model import OutputEvent

    return OutputEvent(stream="stdout", text=text)
