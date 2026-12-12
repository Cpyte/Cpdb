"""Backend interface regressions: the session layer must drive every backend."""

import inspect

from cpdb.backends.base import DebugBackend
from cpdb.backends.lldb import LLDBBackend
from cpdb.backends.ptrace import PtraceBackend
from cpdb.backends.win import WindowsBackend


def test_all_backends_accept_the_session_continue_run_signature():
    for cls in (DebugBackend, LLDBBackend, PtraceBackend, WindowsBackend):
        params = inspect.signature(cls.continue_run).parameters
        assert "state" in params, cls
        assert "timeout" in params, cls
        assert "hint" in params, cls
        assert params["timeout"].default == 60.0, cls
        assert params["hint"].default is False, cls
