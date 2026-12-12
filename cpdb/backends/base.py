"""Backend abstraction for the CPDB debugger.

A backend owns a running native process under the debugger and translates
debugger-agnostic operations (launch, break by tracer symbol, resume,
continue, read process memory, read CPU registers, stop-on-exit) into driver
commands. Each backend emits structured ``BackendEvent`` events on its
private queue; the session layer turns them into ``DebugEvent`` events.

All backends speak the same vocabulary so the session + GUI never touch a raw
debugger CLI. The primary backend is lldb via a persistent subprocess over
pipes (``LLDBBackend``); a ctypes ptrace driver (``PtraceBackend``) is the
Linux fallback and the win/API stub (``WindowsBackend``) is a placeholder.
"""

from __future__ import annotations

import abc
import json
import queue
import time

from cpdb.model import (
    BreakpointKind,
    DebugEvent,
    EventKind,
    StopReason,
    TargetState,
)


class BackendError(Exception):
    pass


class BackendStop:
    """A transcription of one stop: minimal, backends map into DebugEvent."""

    __slots__ = ("reason", "nid", "pc", "frame_count", "address")

    def __init__(self, reason, nid=-1, pc=None, frame_count=0, address=None):
        self.reason = reason
        self.nid = nid if nid is not None else -1
        self.pc = pc
        self.frame_count = frame_count
        self.address = address

    def __repr__(self):
        return f"<BackendStop {self.reason} nid={self.nid} pc={self.pc:#x}>"


class BackendProcess:
    __slots__ = ("pid", "path", "started_at", "exit_code", "died_at")

    def __init__(self, pid, path):
        self.pid = pid
        self.path = path
        self.started_at = time.time()
        self.exit_code = None
        self.died_at = None

    def mark_exited(self, code):
        self.exit_code = code
        self.died_at = time.time()


class DebugBackend(abc.ABC):
    """Interface every driver must implement.

    The backend runs in its own thread; ``poll`` drains its event queue.
    """

    name = "abstract"

    def __init__(self):
        self.events: queue.Queue = queue.Queue()
        self.process: BackendProcess | None = None
        self.state = TargetState.CREATED
        # Optional object exposing feed_input(text)/drain_input(); a backend
        # that reports stalls while the inferior is running may drain it and
        # write the bytes to the inferior's stdin (programs that need input).
        self.input_feeder = None

    # -- lifecycle ---------------------------------------------------------
    @abc.abstractmethod
    def attach(self, binary, argv=None, env=None, cwd=None):
        """Launch (or attach to) the target and take control of it."""

    @abc.abstractmethod
    def detach(self):
        """Detach the debugger; the process may keep running."""

    @abc.abstractmethod
    def terminate(self):
        """Terminate the target process."""

    @abc.abstractmethod
    def continue_run(self, state=None, *, timeout: float = 60.0, hint: bool = False):
        """Resume execution (optionally to a single-stop tracer list).

        ``hint`` asks the backend to prefer a quick stop (used by CLI
        ``continue``); backends that cannot act on it must still accept it so
        the shared session layer works on every platform.
        """

    @abc.abstractmethod
    def break_execution(self):
        """Interrupt a running process (process-group SIGINT via peek)."""

    def interrupt(self):
        """Interrupt a running target without blocking on its reply.

        ``break_execution()`` is blocking (waits for the driver to report the
        stop). Pausing a *concurrent* run needs a non-blocking variant: the
        in-flight ``continue_run`` already owns the output stream and will
        surface the stop itself. Backends where the stop is delivered
        asynchronously can use the blocking default.
        """
        self.break_execution()

    @abc.abstractmethod
    def set_breakpoint(self, bp) -> list:
        """Arm native breakpoints for a DebugBreakpoint; return native ids."""

    @abc.abstractmethod
    def remove_breakpoint(self, bp):
        """Remove every native breakpoint backing a DebugBreakpoint."""

    @abc.abstractmethod
    def read_memory(self, address, size) -> bytes:
        """Read raw process memory at a given address."""

    @abc.abstractmethod
    def read_register(self, name) -> int:
        """Read a named CPU register (e.g. 'sp', 'pc', 'x0'..'x28' on arm64)."""

    def read_backtrace(self) -> list[str]:
        """Raw debugger backtrace lines, innermost (frame #0) first.

        Default: empty. The session parses ``frame #N:`` lines for
        ``cpdbd_t_<nid>`` tracers and user function symbols.
        """
        return []

    def send_stdin(self, text: str):
        """Give the running inferior a line of input."""
        raise NotImplementedError(f"{self.name} backend does not support send_stdin")

    # -- helpers -----------------------------------------------------------
    def poll(self, timeout=0.0):
        """Return a (possibly empty) list of pending backend events."""
        out = []
        deadline = time.time() + timeout
        while True:
            try:
                remaining = max(0.0, deadline - time.time())
                ev = self.events.get(timeout=remaining)
            except queue.Empty:
                break
            out.append(ev)
        return out

    def emit(self, event):
        self.events.put(event)

    def _mk_stop_event(self, stop: BackendStop):
        if stop.reason == StopReason.EXIT:
            ev = DebugEvent()
            ev.kind = "process.exited"
            ev.exit_code = stop.address or 0
            return ev
        ev = DebugEvent()
        ev.kind = "process.stopped"
        ev.stop_reason = stop.reason
        ev.node_nid = stop.nid
        ev.pc = stop.pc
        return ev

    def __repr__(self):
        return f"<{type(self).__name__} {self.name}>"


def serialize_stop(stop: BackendStop) -> str:
    return json.dumps(
        {
            "reason": getattr(stop.reason, "value", str(stop.reason)),
            "nid": stop.nid,
            "pc": stop.pc,
            "frames": stop.frame_count,
            "address": stop.address,
        }
    )


def deserialize_stop(text: str) -> BackendStop:
    data = json.loads(text)
    return BackendStop(
        reason=int(data.get("reason", 0))
        if isinstance(data.get("reason"), int)
        else data.get("reason"),
        nid=data.get("nid"),
        pc=data.get("pc"),
        frame_count=data.get("frames", 0),
        address=data.get("address"),
    )


def factory():
    """Return an available backend instance for this platform."""
    import sys

    if sys.platform == "darwin":
        from cpdb.backends.lldb import LLDBBackend

        return LLDBBackend()
    if sys.platform.startswith("linux"):
        from cpdb.backends.ptrace import PtraceBackend

        return PtraceBackend()
    if sys.platform == "win32":
        from cpdb.backends.win import WindowsBackend

        return WindowsBackend()
    raise BackendError(f"no backend for platform {sys.platform!r}")


def bp_symbol(bp) -> str:
    """The native symbol a breakpoint maps to for the tracer scheme."""
    if bp.kind == BreakpointKind.FUNCTION:
        return f"cpdbd_t_{bp.nid}"
    return f"cpdbd_t_{bp.node_nid}"


# re-export for convenience
BreakpointKind, TargetState  # noqa: B018
