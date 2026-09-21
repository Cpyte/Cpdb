"""Shared debugger core model: sessions, processes, threads, frames, values,
breakpoints, events. Used by the CLI, the GUI and (through the traversal
engine) the native backends — the model never depends on any specific
backend.  CPyte AST nodes and scopes are first-class citizens here.
"""

from __future__ import annotations

import queue
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from .astmodel import (
    AstModel,
    FunctionInfo,
    ScopeKind,
    SourceSpan,
    StepNode,
)

__all__ = [
    "ASTNodeEntered",
    "ASTNodeExited",
    "BreakpointHit",
    "BreakpointKind",
    "DebugBreakpoint",
    "DebugEvent",
    "DebugFrame",
    "DebugProcess",
    "DebugScope",
    "DebugSession",
    "DebugThread",
    "DebugValue",
    "DebugVariable",
    "EventKind",
    "ExceptionEvent",
    "NativeCrashEvent",
    "OutputEvent",
    "PausedEvent",
    "ProcessExited",
    "ProcessStarted",
    "ProcessStopped",
    "RuntimeErrorEvent",
    "StepComplete",
    "StopReason",
    "TargetState",
    "ThreadCreated",
    "ThreadExited",
    "ValueStatus",
]


# ---------------------------------------------------------------------------
# Events
# ---------------------------------------------------------------------------


class DebugEvent:
    kind = "event"

    def __init__(self, session: DebugSession | None = None):
        self.session = session
        self.when = time.time()


class ProcessStarted(DebugEvent):
    kind = "process.started"


class ProcessExited(DebugEvent):
    kind = "process.exited"

    def __init__(self, session=None, exit_code: int = 0):
        super().__init__(session)
        self.exit_code = exit_code


class ProcessStopped(DebugEvent):
    """The native process stopped (breakpoint / step / signal / pause)."""

    kind = "process.stopped"

    def __init__(
        self, session=None, reason: str = "", node_nid: int = -1, short: str = ""
    ):
        super().__init__(session)
        self.reason = reason
        self.node_nid = node_nid
        self.short = short


class ASTNodeEntered(DebugEvent):
    kind = "ast.node_entered"

    def __init__(self, session=None, nid: int = -1):
        super().__init__(session)
        self.nid = nid


class ASTNodeExited(DebugEvent):
    kind = "ast.node_exited"

    def __init__(self, session=None, nid: int = -1):
        super().__init__(session)
        self.nid = nid


class BreakpointHit(DebugEvent):
    kind = "breakpoint.hit"

    def __init__(self, session=None, breakpoint=None, node_nid: int = -1):
        super().__init__(session)
        self.breakpoint = breakpoint
        self.node_nid = node_nid


class StepComplete(DebugEvent):
    kind = "step.complete"


class ExceptionEvent(DebugEvent):
    kind = "exception"

    def __init__(self, session=None, message: str = ""):
        super().__init__(session)
        self.message = message


class RuntimeErrorEvent(DebugEvent):
    kind = "runtime_error"

    def __init__(self, session=None, message: str = "", node_nid: int = -1):
        super().__init__(session)
        self.message = message
        self.node_nid = node_nid


class NativeCrashEvent(RuntimeErrorEvent):
    kind = "native_crash"

    def __init__(
        self,
        session=None,
        message: str = "",
        node_nid: int = -1,
        signal: str = "",
        address: str = "",
    ):
        super().__init__(session, message, node_nid)
        self.signal = signal
        self.address = address


class PausedEvent(DebugEvent):
    kind = "paused"


class ThreadCreated(DebugEvent):
    kind = "thread.created"

    def __init__(self, session=None, tid: int = 0):
        super().__init__(session)
        self.tid = tid


class ThreadExited(DebugEvent):
    kind = "thread.exited"

    def __init__(self, session=None, tid: int = 0):
        super().__init__(session)
        self.tid = tid


class OutputEvent(DebugEvent):
    """Program stdout/stderr captured by the backend."""

    kind = "output"

    def __init__(self, session=None, stream: str = "stdout", text: str = ""):
        super().__init__(session)
        self.stream = stream
        self.text = text


# ---------------------------------------------------------------------------
# Breakpoints
# ---------------------------------------------------------------------------


class BreakpointKind(Enum):
    SOURCE = "source"  # file:line
    FUNCTION = "function"  # by CPyte function name
    AST_NODE = "ast-node"  # internal: a debug id / tracer symbol
    LOGPOINT = "logpoint"  # stop+report or report-and-continue


class StopReason(Enum):
    """Why the target process stopped (backend transcription)."""

    UNKNOWN = 0
    BREAKPOINT = 1
    STEP = 2
    SIGNAL = 3
    EXIT = 4
    INTERRUPT = 5
    EXCEPTION = 6


class TargetState(Enum):
    CREATED = "created"
    RUNNING = "running"
    STOPPED = "stopped"
    EXITED = "exited"


class EventKind(Enum):
    STOPPED = "stopped"
    EXITED = "exited"
    SIGNAL = "signal"
    OUTPUT = "output"


@dataclass
class DebugBreakpoint:
    bp_id: int
    kind: BreakpointKind
    location: str = ""  # display form
    file: str = ""
    line: int = 0
    function: str = ""
    node_nid: int = -1
    condition: str = ""  # CPyte expression, e.g. `n == 50`
    log_message: str = ""
    enabled: bool = True
    hits: int = 0
    native_ids: list[Any] = field(default_factory=list)  # backend handles

    @property
    def description(self) -> str:
        if self.kind == BreakpointKind.FUNCTION:
            return f"breakpoint {self.bp_id} at function {self.function}"
        if self.kind == BreakpointKind.AST_NODE:
            return f"breakpoint {self.bp_id} at AST node {self.node_nid}"
        loc = self.location or f"{self.file}:{self.line}"
        s = f"breakpoint {self.bp_id} at {loc}"
        if self.condition:
            s += f" if {self.condition}"
        if self.log_message:
            s += f" log: {self.log_message}"
        return s


# ---------------------------------------------------------------------------
# Values, variables, frames
# ---------------------------------------------------------------------------


class ValueStatus(Enum):
    AVAILABLE = "available"
    UNAVAILABLE = "unavailable"
    OPTIMIZED_OUT = "optimized-out"
    NOT_CREATED = "not-created"
    ERROR = "error"


@dataclass
class DebugValue:
    """A CPyte value, rendered from native memory via the type system."""

    display: str
    cpy_type: str = ""
    status: ValueStatus = ValueStatus.AVAILABLE
    raw: Any = None
    address: int = 0
    children: list[DebugValue] = field(default_factory=list)

    def tree(self, depth: int = 4) -> DebugValue:
        return self


@dataclass
class DebugVariable:
    name: str
    value: DebugValue
    scope: DebugScope | None = None
    is_argument: bool = False
    status: str = ""  # '' | 'new' | 'changed' | 'same'
    prev_value: str = ""  # rendered value before the change (status=='changed')


@dataclass
class DebugScope:
    """A CPyte-aware execution scope captured at a stop (mirrors scope model)."""

    kind: ScopeKind
    name: str
    variables: list[DebugVariable] = field(default_factory=list)
    scope_id: int = 0
    parent_scope_id: int = 0


@dataclass
class DebugFrame:
    """A native + CPyte frame pair at a stop."""

    depth: int
    ast_nid: int = -1  # AST node id (step node), if known
    step: StepNode | None = None
    function_name: str = ""
    cpy_function: FunctionInfo | None = None
    source: SourceSpan | None = None
    pc: int = 0
    native_name: str = ""  # e.g. `fib`
    native_pc: int = 0
    stack_saved_reg: int = 0  # frame pointer / saved sp
    is_user: bool = True
    variables: list[DebugVariable] = field(default_factory=list)
    scope: DebugScope | None = None
    backtrace_text: str = ""


@dataclass
class DebugThread:
    tid: int
    name: str = ""
    frames: list[DebugFrame] = field(default_factory=list)
    stopped: bool = False
    stop_reason: str = ""


@dataclass
class DebugProcess:
    """A native OS process being debugged (launched by the backend)."""

    pid: int = 0
    path: str = ""
    state: str = "idle"  # idle|running|stopped|exited
    exit_code: int = 0
    started_at: float = 0.0
    is_attached: bool = False
    modules: list[dict] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Session
# ---------------------------------------------------------------------------


class DebugSession:
    """Owns everything a debug run needs: the AST model, the traversal engine,
    the selected backend, breakpoints and the event stream.

    A single instance is shared by the CLI and the GUI so both control the
    exact same debugging process.
    """

    def __init__(self, ast_model: AstModel, main_file: str = ""):
        self.model = ast_model
        self.main_file = main_file or ast_model.main_file
        self.breakpoints: dict[int, DebugBreakpoint] = {}
        self._bp_seq = 1
        self.events: queue.Queue[DebugEvent] = queue.Queue()
        self.process = DebugProcess()
        self.threads: dict[int, DebugThread] = {}
        self.backend = None
        self.traversal = None
        self._lock = threading.RLock()
        self._listeners: list[Any] = []
        self.session_started = None

    # -- breakpoint management -------------------------------------------
    def add_breakpoint(
        self,
        *,
        kind: BreakpointKind,
        location: str = "",
        file: str = "",
        line: int = 0,
        function: str = "",
        node_nid: int = -1,
        condition: str = "",
        log_message: str = "",
        enabled: bool = True,
    ) -> DebugBreakpoint:
        with self._lock:
            bp = DebugBreakpoint(
                bp_id=self._bp_seq,
                kind=kind,
                location=location,
                file=file,
                line=line,
                function=function,
                node_nid=node_nid,
                condition=condition,
                log_message=log_message,
                enabled=enabled,
            )
            self._bp_seq += 1
            native_ids = None
            if self.backend is not None and hasattr(self.backend, "set_breakpoint"):
                native_ids = self.backend.set_breakpoint(bp, self)
            bp.native_ids = native_ids or []
            self.breakpoints[bp.bp_id] = bp
            return bp

    def remove_breakpoint(self, bp_id: int) -> bool:
        with self._lock:
            bp = self.breakpoints.pop(bp_id, None)
            if bp is None:
                return False
            if self.backend is not None:
                self.backend.remove_breakpoint(bp, self)
            return True

    def clear_breakpoints(self) -> None:
        for bp_id in list(self.breakpoints):
            self.remove_breakpoint(bp_id)

    def find_source_breakpoint(self, file: str, line: int) -> DebugBreakpoint | None:
        for bp in self.breakpoints.values():
            if (
                bp.kind in (BreakpointKind.SOURCE, BreakpointKind.LOGPOINT)
                and bp.file == file
                and bp.line == line
            ):
                return bp
        return None

    # -- events ----------------------------------------------------------
    def post(self, ev: DebugEvent) -> None:
        ev.session = self
        self.events.put(ev)
        for cb in list(self._listeners):
            try:
                cb(ev)
            except Exception:
                pass

    def on_event(self, cb) -> None:
        self._listeners.append(cb)

    def drain_events(self, max_items: int = 128) -> list[DebugEvent]:
        out = []
        while max_items > 0:
            try:
                out.append(self.events.get_nowait())
            except queue.Empty:
                break
            max_items -= 1
        return out

    # -- lifecycle -------------------------------------------------------
    def launched(self, pid: int, path: str) -> None:
        self.process.pid = pid
        self.process.path = path
        self.process.state = "running"
        self.process.started_at = time.time()

    def frame(self) -> DebugFrame | None:
        """The current (top) frame at the last stop."""
        if not self.threads:
            return None
        t = self.threads.get(min(self.threads))
        if t is None:
            return None
        return t.frames[0] if t.frames else None

    def active_thread(self) -> DebugThread | None:
        if not self.threads:
            return None
        return self.threads.get(min(self.threads))
