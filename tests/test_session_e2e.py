"""End-to-end session tests: real build + real lldb stepping.

These exercise the entire pipeline (emit -> assemble -> link -> launch ->
AST stepping -> locals). They need lldb on PATH (macOS/Xcode); anything else
is skipped so a Linux CI run still passes using the ptrace parser tests only.
"""

import os
import shutil
import subprocess
import sys
import time

import pytest

from tests.programs import FIB_SRC

_NEEDS_LLDB = shutil.which("lldb")


def _build_fib():
    from cpdb.compiler import debug_build

    import tempfile

    home = tempfile.mkdtemp(prefix="cpdb-e2e-")
    src = os.path.join(home, "fib.cpy")
    with open(src, "w") as f:
        f.write(FIB_SRC)
    out = os.path.join(home, "fib_dbg")
    res = debug_build(src, output=out)
    return home, src, res


def _make_session(home, src, res, builder):
    from cpdb.session import CPDBSession, Sidecar
    from cpdb.traverse import TraversalEngine
    from cpdb.backends.lldb import LLDBBackend

    sidecar = Sidecar(res.metadata_path)
    sidecar.load()
    b = LLDBBackend()
    s = CPDBSession(b, sidecar, model=res.model)
    s.traversal = TraversalEngine(res.model)
    return s


@pytest.mark.skipif(not _NEEDS_LLDB, reason="lldb not available")
def test_session_steps_into_fib_and_reads_locals():
    import tempfile

    from cpdb.model import BreakpointKind, DebugBreakpoint

    home, src, res = _build_fib()
    s = _make_session(home, src, res, None)
    s.backend.attach(res.binary)
    s.backend.set_breakpoint(
        DebugBreakpoint(
            bp_id=0,
            kind=BreakpointKind.AST_NODE,
            node_nid=s.sidecar.funcdef_nid("main"),
        )
    )
    s._on_native_stop(s.backend.run(timeout=30))
    assert s.traversal.state.nid == s.sidecar.funcdef_nid("main")

    s.step_over(timeout=30)
    assert s.traversal.state.nid == 3  # result = fib(10)

    s.step_into(timeout=30)
    assert s.traversal.state.nid == 1  # fib entry
    assert s.traversal.state.function == "fib"

    stk = s.call_stack()
    assert stk and stk[0].function == "fib"
    assert {f.function for f in stk} >= {"fib", "main"}
    tree = s.recursion_tree()
    assert any(r["function"] == "fib" and r["rec_depth"] == 1 for r in tree)

    seq = []
    for _ in range(4):
        ev = s.step_over(timeout=30)
        seq.append(s.traversal.state.nid)
        if ev.kind == "process.exited":
            break
    assert seq[:3] == [9, 10, 11]  # If, b=a?, line4, line5

    locs = {v.name: v for v in s.read_locals()}
    assert "n" in locs
    assert locs["n"].status in ("new", "changed", "same")
    s.kill()


@pytest.mark.skipif(not _NEEDS_LLDB, reason="lldb not available")
def test_session_captures_expression_values():
    """cpdbd value tracing: If/While conditions and assigned values are tagged
    to the step that produced them (Thonny-style trace of decisions)."""
    import tempfile

    from tests.programs import TRACE_SRC

    home = tempfile.mkdtemp(prefix="cpdb-e2e-")
    src = os.path.join(home, "trace.cpy")
    with open(src, "w") as f:
        f.write(TRACE_SRC)
    res = _build_program(home, src, "trace_dbg")
    s = _make_session(home, src, res, None)
    s.launch(res.binary, 30)
    nids = {st["nid"]: (st["kind"], st["line"]) for st in s.sidecar.load()["steps"]}
    print_nid = next(n for n, (k, _ln) in nids.items() if k == "Print")

    s.step_over(30)  # funcdef entry
    assert s.step_expr() is None
    s.step_over(30)  # x = 4
    assert s.step_expr() == (2, 4), s.step_expr()
    s.step_over(30)  # y = 0
    assert s.step_expr() == (3, 0), s.step_expr()
    tagged = s.backend.read_expr_value()
    assert tagged and len(tagged) == 3 and tagged[2] >= 2, tagged  # seq global
    s.step_over(30)  # `if x > 2:` runs -> then-branch -> lands on print
    e = s.step_expr()
    assert e is not None and e[1] == 7, e  # `y = 7` was the last verdict
    assert s.traversal.state.nid == print_nid
    s.backend.terminate()


@pytest.mark.skipif(not _NEEDS_LLDB, reason="lldb not available")
def test_session_traces_fib_conditions():
    """Fib recursion: the `if n < 2` condition is captured live on every
    evaluation, showing both taken (1) and not-taken (0) paths."""
    home, src, res = _build_fib()
    s = _make_session(home, src, res, None)
    s.launch(res.binary, 30)
    conds: dict[int, bool] = {}
    for _ in range(90):
        ev = s.step_into(timeout=30)
        if ev.kind == "process.exited":
            break
        e = s.step_expr()
        if e and e[0] == 9:  # fib's `if n < 2`
            conds[e[1]] = True
    assert set(conds) == {0, 1}, conds
    s.backend.terminate()


@pytest.mark.skipif(not _NEEDS_LLDB, reason="lldb not available")
def test_session_insight_keeps_reused_variable_history():
    """A reused variable name accumulates every value in the Insight log.

    Stepping `x = 10; x = x + 5` must record both bindings (the previous one
    is not overwritten), plus call/return transitions when a function is
    entered.
    """
    import tempfile

    from tests.programs import REUSE_SRC

    home = tempfile.mkdtemp(prefix="cpdb-e2e-")
    src = os.path.join(home, "reuse.cpy")
    with open(src, "w") as f:
        f.write(REUSE_SRC)
    res = _build_program(home, src, "reuse_dbg")
    s = _make_session(home, src, res, None)
    s.launch(res.binary, 30)

    s.step_over(30)  # -> first statement
    assert s.step_expr() is None
    s.step_over(30)  # x = 10
    s.step_over(30)  # x = x + 5
    e = s.step_expr()
    assert e is not None and e[1] == 15, e  # reuse produced the new value

    hist = s.variable_history("main")
    assert "x" in hist, list(hist.keys())
    assert [b["value"] for b in hist["x"]] == [10, 15], hist["x"]

    assign_nid = hist["x"][1]["nid"]
    assert s.sidecar.step(assign_nid).get("name") == "x"
    kinds = {d["kind"] for d in s.decision_trail()}
    assert "Assign" in kinds

    # enter mul by stepping INTO the call: the ledger records the transition
    s.step_over(30)  # if > y: tracer
    s.step_over(30)  # z = x executed; stop at `result = mul(...)` tracer
    s.step_into(30)  # mul entry
    assert any(c["fn"] == "mul" and c["kind"] == "enter" for c in s.call_ledger()), [
        c for c in s.call_ledger()
    ]
    s.step_over(30)  # return a * b tracer (inside mul)
    for _ in range(6):
        ev = s.step_over(30)
        if ev.kind == "process.exited":
            break
    assert any(c["fn"] == "mul" and c["kind"] == "return" for c in s.call_ledger()), [
        c for c in s.call_ledger()
    ]
    fns = s.function_ledger()
    assert "mul" in fns and fns["mul"]["params"] == ["a", "b"]
    assert fns.get("main", {}).get("exit", 0) >= 1
    assert any(c["kind"] == "exit" for c in s.call_ledger())
    s.backend.terminate()


def _build_program(home, src, name):
    from cpdb.compiler import debug_build

    out = os.path.join(home, name)
    return debug_build(src, output=out)


@pytest.mark.skipif(not _NEEDS_LLDB, reason="lldb not available")
def test_session_traces_negative_assignment():
    """Signed values must stay negative when read back from the i64 slot."""
    import tempfile

    home = tempfile.mkdtemp(prefix="cpdb-e2e-neg-")
    src = os.path.join(home, "neg.cpy")
    with open(src, "w") as f:
        f.write("def main():\n    x = -3\n    y = 1\n")
    res = _build_program(home, src, "neg_dbg")
    s = _make_session(home, src, res, None)
    s.launch(res.binary, 30)
    x_nid = next(
        st["nid"]
        for st in s.sidecar.load()["steps"]
        if st.get("name") == "x" and st.get("kind") == "Assign"
    )
    s.step_over(30)  # main entry -> x = -3
    s.step_over(30)  # x = -3 -> y = 1 (verdict tagged to the assignment)
    assert s.step_expr() == (x_nid, -3), s.step_expr()
    s.backend.terminate()


@pytest.mark.skipif(not _NEEDS_LLDB, reason="lldb not available")
def test_condition_trace_does_not_repeat_side_effects():
    """Condition capture must reuse the verdict the branch consumed."""
    import tempfile

    home = tempfile.mkdtemp(prefix="cpdb-e2e-side-")
    src = os.path.join(home, "side.cpy")
    with open(src, "w") as f:
        f.write(
            "def main():\n"
            "    x = input()\n"
            "    if x > 0:\n"
            "        print(111)\n"
            "    else:\n"
            "        print(222)\n"
        )
    env = dict(os.environ)
    env["PYTHONPATH"] = os.path.dirname(os.path.dirname(__file__))
    r = subprocess.run(
        [
            sys.executable,
            "-m",
            "cpdb.cli",
            src,
            "--commands",
            "c",
            "--input",
            "41",
            "--quit-exit",
        ],
        capture_output=True,
        text=True,
        timeout=240,
        env=env,
        cwd=home,
    )
    assert r.returncode == 0, r.stderr
    out = r.stdout.replace("print(222)", "")  # source listings may show the line
    assert "111" in out and "222" not in out, r.stdout


@pytest.mark.skipif(not _NEEDS_LLDB, reason="lldb not available")
def test_session_watch_and_frame_locals():
    """Watch expressions evaluate against the current frame; per-frame locals
    report the innermost box with a note when recursion is involved."""
    import tempfile

    home, src, res = _build_fib()
    s = _make_session(home, src, res, None)
    s.launch(res.binary, 30)

    s.step_over(30)   # main body: result = fib(10)
    s.step_into(30)   # fib entry (state function == 'fib')
    s.step_over(30)   # first fib statement: `if n < 2`

    # watch expressions: 'a' not in fib scope, 'n' is fib's arg
    rows = s.watch(["n + 1", "n", "a"])
    assert rows[0]["type"] == "int", rows[0]
    assert rows[1]["type"] == "int", rows[1]
    assert rows[2]["type"] == ""     # a is not in scope

    # recursion: step until fib appears on the stack >1 times
    stk = s.call_stack()
    for _ in range(20):
        frame_fibs = [i for i, f in enumerate(stk) if f.function == "fib"]
        if len(frame_fibs) > 1:
            break
        ev = s.step_into(30)
        if ev.kind == "process.exited":
            break
        stk = s.call_stack()
    frame_fibs = [i for i, f in enumerate(stk) if f.function == "fib"]
    assert len(frame_fibs) > 1  # otherwise the checks below silently vanish
    parent = frame_fibs[-1]  # shallowest fib frame (>0) vs the live box
    fr = s.read_frame_locals(parent)
    assert fr["fn"] == "fib"
    assert fr["vars"], fr     # cache must resolve real parent locals
    inn = s.read_frame_locals(0)
    n_parent = {v.name: v for v in fr["vars"]}.get("n")
    n_inn = {v.name: v for v in inn["vars"]}.get("n")
    assert n_parent is not None and n_inn is not None
    assert n_parent.value.display != n_inn.value.display, (
        "parent frame must show its OWN n, not the innermost copy"
    )
    s.kill()


@pytest.mark.skipif(not _NEEDS_LLDB, reason="lldb not available")
def test_session_continue_to_line():
    """continue_to_line runs until the target source line, arm + clear bps."""
    import tempfile

    home, src, res = _build_fib()
    s = _make_session(home, src, res, None)
    s.launch(res.binary, 30)

    s.step_over(30)  # main body: result = fib(10)
    target = next(
        st for st in s.sidecar.load()["steps"]
        if st.get("function") == "fib" and st.get("kind") == "If"
    )
    # continue_to_line for fib's `if n < 2`
    ev = s.continue_to_line(target["file"], target["line"])
    assert ev is not None and ev.kind != "process.exited"
    assert s.traversal.state.nid == target["nid"], s.traversal.state.nid
    assert s.traversal.state.function == "fib"
    assert not any(b < 0 for b in s.bps), "transient bps must be cleared"
    s.kill()


@pytest.mark.skipif(not _NEEDS_LLDB, reason="lldb not available")
def test_session_post_exit_steps_are_instant():
    """Regression for the fuzz-stall: after the process exits, every step_*
    used to waste ~38 s re-driving a dead inferior. The reason: resume()/
    launch() stored the DebugEvent in self.last_stop, so _native_exited()
    (which read .reason off the BackendStop) never fired and the guard was
    dead code. Step/resume must return a fast synthetic EXIT instead."""
    import time as _time

    home, src, res = _build_fib()
    s = _make_session(home, src, res, None)
    s.launch(res.binary, 30)

    s.step_over(30)
    s.step_over(30)
    ev = s.step_into(30)  # fib recurses to completion -> process exits
    for _ in range(6):
        if ev.kind == "process.exited":
            break
        ev = s.step_over(30)
    assert ev.kind == "process.exited", ev.kind

    t0 = _time.monotonic()
    for _ in range(10):
        assert s.step_over(30).kind == "process.exited"
    assert s.step_into(30).kind == "process.exited"
    assert s.step_out(30).kind == "process.exited"
    assert s.continue_to_line(src, 3).kind == "process.exited"
    assert _time.monotonic() - t0 < 5, "post-exit steps stalled (~38s each)"
    s.kill()


@pytest.mark.skipif(not _NEEDS_LLDB, reason="lldb not available")
def test_session_breakpoint_disable_enable_delete():
    """Thonny-style bp lifecycle: a source bp can be disabled (traps removed,
    native ids cleared) and re-armed, then deleted without a tracker id."""
    home, src, res = _build_fib()
    s = _make_session(home, src, res, None)
    s.launch(res.binary, 30)

    bp = s.add_source_breakpoint(src, 4)
    bp_id = bp.bp_id
    assert bp.enabled and bp.native_ids, bp
    native = set(bp.native_ids)

    s.set_breakpoint_enabled(bp_id, False)
    assert not bp.enabled and not bp.native_ids

    s.set_breakpoint_enabled(bp_id, True)
    assert bp.enabled and bp.native_ids and set(bp.native_ids) != native

    assert s.remove_breakpoint(bp_id) is True
    assert bp_id not in s.bps
    s.kill()


@pytest.mark.skipif(not _NEEDS_LLDB, reason="lldb not available")
def test_session_restart_preserves_breakpoints():
    """Rerun keeps user breakpoints armed across a full relaunch."""
    home, src, res = _build_fib()
    s = _make_session(home, src, res, None)
    s.launch(res.binary, 30)

    bp = s.add_source_breakpoint(src, 4)
    ev = s.restart(res.binary)
    assert ev.kind in ("process.stopped", "process.exited"), ev.kind
    kept = s.bps.get(bp.bp_id)
    assert kept is not None and kept.enabled and kept.native_ids
    s.kill()


@pytest.mark.skipif(not _NEEDS_LLDB, reason="lldb not available")
def test_session_frame_locals_are_per_frame():
    """Regression: locals were decoded from ONE box per function, which the
    compiler refreshes on every tracer — so every recursive fib frame showed
    the innermost copy. The per-frame address cache must return each frame's
    OWN `n`, stable across repeated reads, and distinct from the live frame."""
    home, src, res = _build_fib()
    s = _make_session(home, src, res, None)
    s.launch(res.binary, 30)

    for _ in range(30):
        ev = s.step_into(30)
        if ev.kind == "process.exited":
            break
        stk = s.call_stack()
        fibs = [i for i, f in enumerate(stk) if f.function == "fib"]
        if len(fibs) > 1:
            break

    stk = s.call_stack()
    fibs = [i for i, f in enumerate(stk) if f.function == "fib"]
    assert len(fibs) > 1, "never reached recursion"

    parent = fibs[-1]  # shallowest fib frame on the stack
    fr = s.read_frame_locals(parent)
    inn = s.read_frame_locals(0)
    n_parent = {v.name: v for v in fr["vars"]}["n"]
    n_inn = {v.name: v for v in inn["vars"]}["n"]
    assert n_parent.value.display != n_inn.value.display, (
        f"parent n={n_parent.value.display} must differ from innermost "
        f"n={n_inn.value.display}"
    )

    again = s.read_frame_locals(parent)
    n2 = {v.name: v for v in again["vars"]}["n"]
    assert n2.value.display == n_parent.value.display, "parent n must be stable"
    inn2 = s.read_frame_locals(0)
    assert {v.name: v for v in inn2["vars"]}["n"].value.display == n_inn.value.display
    s.kill()

    # after exit everything is gone
    assert s.read_frame_locals(0)["vars"] == []


@pytest.mark.skipif(not _NEEDS_LLDB, reason="lldb not available")
def test_session_heap_view():
    """heap_view() emits box cards per live function plus cell cards for the
    value pointers inside each box."""
    home, src, res = _build_fib()
    s = _make_session(home, src, res, None)
    s.launch(res.binary, 30)
    for _ in range(4):
        ev = s.step_into(30)
        if ev.kind == "process.exited":
            break
    cards = s.heap_view()
    kinds = {c["kind"] for c in cards}
    assert "box" in kinds
    assert any(c["detail"].startswith("cpdbd_box_fib") for c in cards)
    assert any(c["detail"].startswith("cpdbd_box_main") for c in cards)
    assert any("fib." in c["detail"] for c in cards if c["kind"] != "box")
    s.kill()


@pytest.mark.skipif(not _NEEDS_LLDB, reason="lldb not available")
def test_session_pause_interrupts_running_program():
    """Pause while the inferior is running: SIGSTOP the pid, fold the stop into
    a normal event, then keep stepping and run to exit."""
    import tempfile
    import threading

    LOOP = """\
def spin():
    n = 2000000000
    while n > 0:
        n = n - 1

def main():
    spin()
    spin()
    spin()
    spin()
"""
    home = tempfile.mkdtemp(prefix="cpdb-pause-")
    src = os.path.join(home, "spin.cpy")
    with open(src, "w") as f:
        f.write(LOOP)
    res = _build_program(home, src, "spin_dbg")
    s = _make_session(home, src, res, None)
    s.launch(res.binary, 30)
    s.step_over(30)  # into spin -> loop tail

    out = {}

    def _run():
        try:
            out["ev"] = s.resume(timeout=45)
        except BaseException as e:  # noqa: BLE001 - surfaced below
            out["err"] = repr(e)

    threading.Thread(target=_run, daemon=True).start()
    time.sleep(2.0)
    t0 = time.monotonic()
    ev = s.pause(timeout=15)
    dt = time.monotonic() - t0
    assert dt < 5, f"pause stalled ({dt:.2f}s)"
    assert getattr(ev, "kind", None) in ("signal", "process.stopped"), ev
    assert not s.running
    ev2 = s.step_over(30)
    assert ev2.kind == "process.stopped", ev2.kind
    # The remaining spins take 30-55 s on this machine (SIGSTOP + stepping
    # overhead), so a bounded resume can legitimately time out while the loop is
    # still running. Accept either natural exit or a long-run stop (the loop
    # is still live in the latter case); verify the session stays coherent.
    ev3 = s.resume(timeout=90)
    assert ev3.kind in ("process.exited", "process.stopped"), ev3.kind
    if ev3.kind == "process.stopped":
        ev4 = s.resume(timeout=90)
        assert ev4.kind in ("process.exited", "process.stopped"), ev4.kind
    s.kill()


@pytest.mark.skipif(not _NEEDS_LLDB, reason="lldb not available")
def test_cli_feeds_program_input_when_blocked():
    import tempfile

    from tests.programs import IO_SRC

    home = tempfile.mkdtemp(prefix="cpdb-e2e-in-")
    src = os.path.join(home, "io.cpy")
    with open(src, "w") as f:
        f.write(IO_SRC)
    env = dict(os.environ)
    env["PYTHONPATH"] = "%s:%s" % (
        os.path.join(os.path.dirname(os.path.dirname(__file__))),
        env.get("PYTHONPATH", ""),
    )
    wsw = env.get("WEW_SOURCE")
    if wsw and wsw not in env["PYTHONPATH"]:
        env["PYTHONPATH"] = env["PYTHONPATH"] + ":" + wsw
    r = subprocess.run(
        [
            sys.executable,
            "-m",
            "cpdb.cli",
            src,
            "--commands",
            "c",
            "--input",
            "41",
            "--quit-exit",
            "--echo-stops",
        ],
        capture_output=True,
        text=True,
        timeout=240,
        env=env,
        cwd=home,
    )
    assert r.returncode == 0, r.stderr
    assert "42" in r.stdout, r.stdout


@pytest.mark.skipif(not _NEEDS_LLDB, reason="lldb not available")
def test_cli_runs_to_exit_via_commands():
    import tempfile

    home = tempfile.mkdtemp(prefix="cpdb-cli-")
    src = os.path.join(home, "fib.cpy")
    with open(src, "w") as f:
        f.write(FIB_SRC)
    env = dict(os.environ)
    env["PYTHONPATH"] = "%s:%s" % (
        os.path.join(os.path.dirname(os.path.dirname(__file__))),
        env.get("PYTHONPATH", ""),
    )
    wsw = env.get("WEW_SOURCE")
    if wsw and wsw not in env["PYTHONPATH"]:
        env["PYTHONPATH"] = env["PYTHONPATH"] + ":" + wsw
    r = subprocess.run(
        [
            sys.executable,
            "-m",
            "cpdb.cli",
            src,
            "--commands",
            "c",
            "--quit-exit",
            "--echo-stops",
        ],
        capture_output=True,
        text=True,
        timeout=240,
        env=env,
        cwd=home,
    )
    assert r.returncode == 0, r.stderr
    assert "55" in r.stdout, r.stdout
