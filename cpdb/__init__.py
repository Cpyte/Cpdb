"""cpdb — the CPyte Native AST Debugger.

Public entry points:

    cpy debug <program.cpy>       interactive command line debugger (cpdb.cli)
    cpdb.gui                      Thonny-style native GUI over the same core
    cpdb.DebugSession             shared session core used by both interfaces
"""

from .model import (
    ASTNodeEntered,
    ASTNodeExited,
    BreakpointHit,
    DebugBreakpoint,
    DebugEvent,
    DebugFrame,
    DebugScope,
    DebugSession,
    DebugThread,
    DebugValue,
    DebugVariable,
    ExceptionEvent,
    ProcessExited,
    ProcessStarted,
    ProcessStopped,
    RuntimeErrorEvent,
    StepComplete,
)

__version__ = "0.1.0"
