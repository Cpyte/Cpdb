"""Unit tests for session call stack / recursion tree / var diffs / stdin
feed — no debugger or real binary required."""

import json
import os
import struct
import tempfile
import threading
from types import SimpleNamespace

import pytest

from cpdb.model import BreakpointKind, DebugBreakpoint, DebugEvent, StopReason
from cpdb.session import CPDBSession, CallFrame, Sidecar, parse_backtrace
from cpdb.traverse import StopCandidate, StopTarget


def _mini_sidecar(path, fn="f"):
    data = {
        "format": "cpdb.jp0",
        "main_file": "mini.cpy",
        "files": ["mini.cpy"],
        "source": {"mini.cpy": "print(1)"},
        "functions": [
            {"name": "main", "funcdef_nid": 1},
            {"name": fn, "funcdef_nid": 2},
        ],
        "steps": [],
        "nid_max": 2,
        "boxes": {
            fn: [
                {"name": "x", "type": "int", "size": 4},
                {"name": "y", "type": "int", "size": 4},
            ]
        },
    }
    with open(path, "w") as f:
        json.dump(data, f)


class FakeBackend:
    name = "fake"

    def __init__(self, x, y):
        ptr0 = 0x5000
        ptr1 = 0x5008
        cell0 = struct.pack("<i", x)
        cell1 = struct.pack("<i", y)
        box = struct.pack("<QQ", ptr0, ptr1)
        self.mem = {}
        for i, b in enumerate(box):
            self.mem[0x4000 + i] = b
        for i, b in enumerate(cell0):
            self.mem[ptr0 + i] = b
        for i, b in enumerate(cell1):
            self.mem[ptr1 + i] = b

    def read_memory(self, address, size):
        out = bytearray()
        for i in range(size):
            out.append(self.mem.get(address + i, 0))
        return bytes(out)

    def read_symbol_address(self, name):
        return 0x4000

    def read_backtrace(self):
        return []


def _session(tmpdir, x=5, y=7):
    sc = os.path.join(tmpdir, "mini.cpdb.json")
    _mini_sidecar(sc)
    s = CPDBSession(FakeBackend(x, y), Sidecar(sc), model=None)
    s.traversal = SimpleNamespace(state=SimpleNamespace(function="f", nid=2))
    return s


# -- backtrace parser ---------------------------------------------------------


def test_parse_backtrace_folds_tracers():
    bt = [
        "    frame #0: 0x1000 fib_dbg`cpdbd_t_9",
        "    frame #1: 0x1004 fib_dbg`fib + 68",
        "    frame #2: 0x1008 fib_dbg`cpdbd_t_22",
        "    frame #3: 0x100c fib_dbg`fib + 88",
        "    frame #4: 0x1010 fib_dbg`main + 56",
        "    frame #5: 0x1014 dyld`start + 6992",
    ]
    frames = parse_backtrace(bt, lambda n: {"fib": 1, "main": 2}.get(n, 0))
    got = [(f.function, f.nid, f.tracer_nid) for f in frames]
    assert got == [("fib", 1, 9), ("fib", 1, 22), ("main", 2, -1)]


def test_parse_backtrace_ignores_noise():
    frames = parse_backtrace(["frame #1: 0x0 libc`read", "(lldb) bt"], lambda n: 0 or None)
    assert frames == []


# -- call stack + recursion tree ----------------------------------------------


def test_call_stack_fallbacks_to_traversal(tmp_path):
    s = _session(str(tmp_path))
    s._frames = []
    assert s.call_stack()[0].function == "f"


def test_recursion_tree_counts_recursion(tmp_path):
    s = _session(str(tmp_path))
    s._frames = [CallFrame(0, "fib", 1), CallFrame(1, "fib", 1), CallFrame(2, "main", 2)]
    s._update_call_tree()  # one native stop on this path
    rows = s.recursion_tree()
    by = {(r["function"], r["depth"]): r for r in rows}
    assert by[("main", 0)]["visits"] == 1
    assert by[("fib", 1)]["rec_depth"] == 2
    assert by[("fib", 2)]["current"] is True

    # Reading the tree (GUI repaint, CLI `tree`) must not inflate visits.
    assert [r["visits"] for r in s.recursion_tree()] == [r["visits"] for r in rows]
    s._update_call_tree()  # a second stop on the same path
    by2 = {(r["function"], r["depth"]): r for r in s.recursion_tree()}
    assert by2[("main", 0)]["visits"] == 2


def test_recursion_rows_are_root_first(tmp_path):
    s = _session(str(tmp_path))
    s._frames = [CallFrame(0, "fib", 1), CallFrame(1, "fib", 1), CallFrame(2, "main", 2)]
    s._update_call_tree()
    rows = s.recursion_tree()
    assert [r["depth"] for r in rows] == [0, 1, 2]


# -- variable diffs ------------------------------------------------------------


def test_var_diff_new_changed_same(tmp_path):
    s = _session(str(tmp_path), x=5, y=7)
    first = {v.name: v for v in s.read_locals()}
    assert first["x"].status == "new" and first["y"].status == "new"

    s.backend = FakeBackend(x=9, y=7)
    second = {v.name: v for v in s.read_locals()}
    assert second["x"].status == "changed"
    assert second["x"].prev_value == "5"
    assert second["x"].value.display == "9"
    assert second["y"].status == "same"


def test_read_locals_without_backend(tmp_path):
    s = _session(str(tmp_path))
    s.backend = None
    assert s.read_locals() == []


# -- stdin feed ----------------------------------------------------------------


def test_feed_and_drain_input(tmp_path):
    s = _session(str(tmp_path))
    assert s.drain_input() == ""
    s.feed_input("hello")
    s.feed_input("world\n")
    assert s.drain_input() == "hello\nworld\n"
    assert s.drain_input() == ""


def test_feed_ignores_empty(tmp_path):
    s = _session(str(tmp_path))
    s.feed_input("")
    s.feed_input("  ")
    assert s.drain_input() == "  \n"


# -- sidecar garbage tolerance --------------------------------------------------


def test_sidecar_load_tolerates_garbage(tmp_path):
    """Fuzz regression: binary/non-UTF8 or structurally-wrong-but-valid JSON
    used to raise UnicodeDecodeError / TypeError / AttributeError from load()
    and the accessor shorthands."""
    cases = [
        b"\xff\xfe\x00\x80invalid",      # not valid UTF-8
        b"{",                            # truncated JSON
        b"null",                         # valid JSON, not a dict
        b"5",
        b'"str"',
        b"[1, 2]",
        b'{"steps": 5}',                 # structurally wrong list
        b'{"steps": [{"nid": 1}], "boxes": [], "functions": 3}',
        b'{"steps": [1, 2], "boxes": {"main": {}}, "functions": [7]}',
    ]
    for i, raw in enumerate(cases):
        p = tmp_path / f"case{i}.cpdb.json"
        p.write_bytes(raw)
        sc = Sidecar(str(p))
        data = sc.load()
        assert isinstance(data, dict)
        assert isinstance(sc.steps_by_nid(), dict)
        assert isinstance(sc.step(1), dict) or sc.step(1) is None
        assert isinstance(sc.boxes("main"), list)
        assert isinstance(sc.source("main.cpy"), str)
        assert isinstance(sc.funcdef_nid("main"), int)


# -- state / lifecycle regressions -----------------------------------------


class SteppingBackend(FakeBackend):
    """Fake backend that records armed nodes and can simulate a dead driver."""

    def __init__(self, x=5, y=7, fail=False):
        super().__init__(x, y)
        self.armed: list[int] = []
        self.armed_history: list[int] = []
        self.fail = fail
        self.terminated = False

    def set_breakpoint(self, bp):
        self.armed.append(bp.node_nid)
        self.armed_history.append(bp.node_nid)
        return [bp.node_nid]

    def remove_breakpoint(self, bp):
        for nid in bp.native_ids or []:
            if nid in self.armed:
                self.armed.remove(nid)

    def continue_run(self, *, timeout=60.0, hint=False):
        if self.fail:
            raise ConnectionError("dead backend")
        return SimpleNamespace(reason=StopReason.BREAKPOINT, nid=4, pc=None)

    def terminate(self):
        self.terminated = True


def _fake_traversal(nid=2, fn="f", successor_nid=4, successor_fn="main"):
    state = SimpleNamespace(nid=nid, function=fn, reason="")

    def on_stop(new_nid, reason=""):
        state.nid = new_nid
        state.reason = reason

    return SimpleNamespace(
        state=state,
        on_stop=on_stop,
        successor=lambda _nid: SimpleNamespace(nid=successor_nid, function=successor_fn),
        step_over=lambda _nid: StopTarget(reason="step", candidates=[]),
        step_out=lambda _nid: StopTarget(reason="step-out", candidates=[]),
        reset=lambda: None,
    )


def test_resume_failure_clears_temp_breakpoints_and_running(tmp_path):
    s = _session(str(tmp_path))
    b = SteppingBackend(fail=True)
    s.backend = b
    s.traversal = _fake_traversal()
    s.traversal.step_over = lambda nid: StopTarget(
        reason="step", candidates=[StopCandidate("f", 4)]
    )
    with pytest.raises(ConnectionError):
        s.step_over()
    assert b.armed == []
    assert [bp for bp in s.bps.values() if bp.bp_id < 0] == []
    assert s.running is False


def test_step_out_arms_caller_successor(tmp_path):
    s = _session(str(tmp_path))
    b = SteppingBackend()
    s.backend = b
    s.traversal = _fake_traversal(nid=2, fn="fib", successor_nid=4)
    s._steps = {
        2: {"nid": 2, "function": "fib", "index": 0},
        3: {"nid": 3, "function": "main", "index": 0},
        4: {"nid": 4, "function": "main", "index": 1},
    }
    s._frames = [
        CallFrame(0, "fib", 1, tracer_nid=2),
        CallFrame(1, "main", 2, tracer_nid=3),
    ]
    s.step_out()
    assert 4 in b.armed_history  # caller's post-call statement, not a dead resume


class BlockingFailBackend(SteppingBackend):
    """Holds a resume open until interrupted, then fails it."""

    def __init__(self):
        super().__init__(fail=True)
        self.entered = threading.Event()
        self.interrupted = threading.Event()

    def continue_run(self, *, timeout=60.0, hint=False):
        self.entered.set()
        self.interrupted.wait(3)
        raise ConnectionError("dead backend")

    def interrupt(self):
        self.interrupted.set()


def test_pause_ignores_stale_stop_when_resume_fails(tmp_path):
    s = _session(str(tmp_path))
    s.traversal = _fake_traversal()
    stale = DebugEvent()
    stale.kind = "process.stopped"
    s.last_stop = stale
    b = BlockingFailBackend()
    s.backend = b
    errors = []

    def run():
        try:
            s.resume()
        except ConnectionError as e:
            errors.append(e)

    t = threading.Thread(target=run)
    t.start()
    try:
        assert b.entered.wait(2)
        assert s.pause(timeout=2) is None  # not the stale event from before resume
    finally:
        b.interrupted.set()
        t.join(2)
    assert errors and s.running is False


def test_restart_preserves_unique_breakpoint_ids(tmp_path, monkeypatch):
    s = _session(str(tmp_path))
    s.traversal = _fake_traversal()
    s.bps[1] = DebugBreakpoint(
        bp_id=1, kind=BreakpointKind.SOURCE, file="mini.cpy", line=1
    )
    s._bp_seq = 2
    s._last_binary = "mini_dbg"
    monkeypatch.setattr("cpdb.backends.base.factory", lambda: SteppingBackend())
    monkeypatch.setattr(s, "launch", lambda *a, **k: DebugEvent())
    s.restart()
    assert 1 in s.bps
    assert s.add_source_breakpoint("mini.cpy", 1).bp_id == 2


def test_call_ledger_attributes_return_to_popped_frame(tmp_path):
    s = _session(str(tmp_path))
    s._frames = [CallFrame(0, "fib", 1), CallFrame(1, "main", 2)]
    s._prev_ctx = ("fib", 3)  # previous stop was one frame deeper in fib
    s._record_call_level()
    last = s.call_ledger()[-1]
    assert (last["kind"], last["fn"], last["other"]) == ("return", "fib", "to main")


def test_kill_marks_session_exited(tmp_path):
    s = _session(str(tmp_path))
    b = SteppingBackend()
    s.backend = b
    s.traversal = _fake_traversal()
    s.kill()
    assert b.terminated is True
    assert s._native_exited() is True
    assert s.step_over().kind == "process.exited"
    assert b.armed == []  # the step never reached the dead backend


# -- value tracing regressions ---------------------------------------------


def test_signed_i64_trace_word(tmp_path):
    s = _session(str(tmp_path))
    assert s._signed_expr_value(2**64 - 1, {"name": "x", "type": "i64"}) == -1
    assert (
        s._signed_expr_value(2**64 - 1, {"name": "x", "type": "uint64"})
        == 2**64 - 1
    )
    assert s._signed_expr_value(5, {"name": "x", "type": "int"}) == 5


def test_decision_trail_is_attributed_and_not_duplicated(tmp_path):
    p = tmp_path / "dec.cpdb.json"
    p.write_text(
        json.dumps(
            {
                "steps": [
                    {
                        "nid": 7,
                        "kind": "Assign",
                        "function": "fib",
                        "name": "x",
                        "type": "int",
                        "line": 1,
                    }
                ],
                "boxes": {},
            }
        )
    )
    s = CPDBSession(FakeBackend(5, 7), Sidecar(str(p)), model=None)
    s.traversal = SimpleNamespace(state=SimpleNamespace(function="main", nid=8))
    s.backend.read_expr_value = lambda: (7, 5, 11)
    s._capture_expr(DebugEvent(), 8)
    trail = s.decision_trail()
    assert len(trail) == 1
    assert trail[0]["fn"] == "fib"  # producing step, not the reader's frame
    s._capture_expr(DebugEvent(), 8)  # same verdict at the same stop
    assert len(s.decision_trail()) == 1
    s.backend.read_expr_value = lambda: (7, 5, 12)  # loop re-executed it
    s._capture_expr(DebugEvent(), 8)
    assert len(s.decision_trail()) == 2


def test_decision_dedupe_fallback_without_seq(tmp_path):
    p = tmp_path / "dec.cpdb.json"
    p.write_text(
        json.dumps(
            {
                "steps": [
                    {
                        "nid": 7,
                        "kind": "If",
                        "function": "main",
                        "line": 1,
                    }
                ],
                "boxes": {},
            }
        )
    )
    s = CPDBSession(FakeBackend(5, 7), Sidecar(str(p)), model=None)
    s.traversal = SimpleNamespace(state=SimpleNamespace(function="main", nid=8))
    s.backend.read_expr_value = lambda: (7, 1)  # older binary, no seq global
    s._capture_expr(DebugEvent(), 8)
    s._capture_expr(DebugEvent(), 8)
    assert len(s.decision_trail()) == 1