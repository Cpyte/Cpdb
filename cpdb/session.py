"""Debug session glue: AST traversal engine + native backend.

``resolve_target`` turns a ``TraversalEngine`` stop target into armed tracer
breakpoints; every resume stops at the first tracer hit and is translated back
into a traversal state + readable locals through the ``cpdbd_node`` / ``cpdbd_box``
contract (no DWARF needed).
"""

from __future__ import annotations

import json
import os
import re
import signal
import threading
import time
from dataclasses import dataclass

from cpdb.model import (
    BreakpointKind,
    DebugBreakpoint,
    DebugEvent,
    DebugScope,
    DebugVariable,
    DebugFrame,
    StopReason,
    ValueStatus,
)
from cpdb.traverse import TraversalEngine, StopTarget, StopCandidate
from cpdb.values import decode_value


@dataclass
class CallFrame:
    """One live user-function frame, innermost first."""
    depth: int
    function: str
    nid: int = -1
    tracer_nid: int = -1  # statement tracer on top of this frame, if any


_BT_FRAME_RE = re.compile(r"frame #(\d+):\s+\S+\s+[^\s`]+`([^ `+]+)")
_BT_TRACER_RE = re.compile(r"cpdbd_t_(\d+)")

# Types whose i64 trace bit pattern is a signed value (the debugger reads the
# raw 64-bit word as unsigned from lldb's `p/x` output).
_SIGNED_INT_TYPES = {
    "int", "i8", "i16", "i32", "int8", "int16", "int32",
    "i64", "int64", "long", "bool", "char",
}


def parse_backtrace(lines, user_nid):
    """Map raw ``thread backtrace`` lines to user CallFrames.

    ``user_nid(name)`` returns the funcdef nid for a CPyte function name (or 0).
    Tracer-only frames (``cpdbd_t_<nid>``) are folded into the enclosing user
    frame; runtime/dyld symbols are dropped.
    """
    entries = []
    for ln in lines:
        m = _BT_FRAME_RE.search(ln)
        if not m:
            continue
        entries.append((int(m.group(1)), m.group(2)))

    frames = []  # index-order (frame #0 first = innermost)
    pending_tracer = -1
    for _idx, sym in entries:
        tm = _BT_TRACER_RE.search(sym)
        if tm:
            pending_tracer = int(tm.group(1))
            continue
        nid = user_nid(sym)
        if not nid:
            continue
        frames.append(
            CallFrame(depth=len(frames), function=sym, nid=nid, tracer_nid=pending_tracer)
        )
        pending_tracer = -1
    return frames


class Sidecar:
    """Lazily-read companion metadata of a debug binary."""

    def __init__(self, path: str):
        self.path = path
        self.data = None

    def load(self):
        if self.data is None:
            try:
                with open(self.path) as f:
                    self.data = json.load(f)
            except (OSError, ValueError, UnicodeDecodeError):
                self.data = {}
            if not isinstance(self.data, dict):
                self.data = {}
        return self.data

    # -- shorthands -------------------------------------------------------
    def steps_by_nid(self) -> dict:
        steps = self.load().get("steps")
        if not isinstance(steps, list):
            return {}
        return {s["nid"]: s for s in steps if isinstance(s, dict) and "nid" in s}

    def step(self, nid: int) -> dict | None:
        return self.steps_by_nid().get(nid)

    def boxes(self, function: str) -> list[dict]:
        boxes = self.load().get("boxes", {})
        if not isinstance(boxes, dict):
            return []
        return boxes.get(function, []) if isinstance(boxes.get(function), list) else []

    def source(self, file: str) -> str:
        src = self.load().get("source", {})
        return src.get(file, "") if isinstance(src, dict) else ""

    def funcdef_nid(self, name: str) -> int:
        funcs = self.load().get("functions")
        if not isinstance(funcs, list):
            return -1
        for f in funcs:
            if isinstance(f, dict) and f.get("name") == name:
                return f.get("funcdef_nid", -1)
        return -1


class CPDBSession:
    """Owns one debug run end to end (CLI and GUI share this type)."""

    def __init__(self, backend, sidecar: Sidecar, model=None):
        self.backend = backend
        self.sidecar = sidecar
        self.model = model
        self.traversal = TraversalEngine(model) if model is not None else None
        self.events: list[DebugEvent] = []
        self.bps: dict[int, DebugBreakpoint] = {}
        self._bp_seq = 1
        self._temp_seq = 0
        self.running = False
        # `running` and `last_stop` are read by the GUI's Pause thread; publish
        # them together, with a sequence number so Pause cannot mistake an old
        # stop for the one it just interrupted.
        self._state_lock = threading.RLock()
        self._stop_seq = 0
        self.last_stop = None
        self.last_expr = None  # {"nid": int, "value": int} of the last valued step
        self._last_expr_sig = None  # last verdict signature (seq when available)
        self.step_reason = ""
        self._steps = sidecar.steps_by_nid()
        self._inbuf: list[str] = []  # program stdin lines (GUI/CLI feed)
        self._frames: list[CallFrame] = []  # real call stack (innermost first)
        self._tree: dict[tuple, dict] = {}  # recursion tree nodes
        self._tree_order: list[tuple] = []
        self._var_snap: dict[str, tuple[str, str]] = {}
        # Per-frame locals: the compiler keeps ONE debug box per function and
        # refreshes it on every tracer, so only the INNERMOST invocation's
        # slot addresses are ever readable from the box. To show a parent
        # frame's own values we copy the box's alloca addresses for the frame
        # that was current at each stop into a cache keyed by stack ordinal
        # (0 = innermost); children never touch a parent's locals, so those
        # addresses stay valid (and values frozen) until the frame is popped.
        self._frame_loc_cache: dict[int, dict[str, int]] = {}
        self._frame_loc_fns: dict[int, str] = {}
        self._frame_loc_depth = 0
        # Insight log (decisions, per-name bindings, call ledger)
        self._decisions: list[dict] = []
        self._bindings: dict[tuple, list[dict]] = {}  # (fn,name)->[entry]
        self._call_events: list[dict] = []
        self._fn_totals: dict[str, dict] = {}  # fn->{enter,exit,last_params}
        self._prev_ctx: tuple | None = None  # (function, depth) of last stop

    # -- program stdin ----------------------------------------------------
    def feed_input(self, text: str):
        """Queue a line for the *running* program's stdin."""
        if not text:
            return
        if not text.endswith("\n"):
            text += "\n"
        self._inbuf.append(text)

    def drain_input(self) -> str:
        if not self._inbuf:
            return ""
        out = "".join(self._inbuf)
        self._inbuf.clear()
        return out

    # -- lifecycle --------------------------------------------------------
    def launch(self, binary, timeout: float = 60.0, stop_at_entry: bool = True) -> DebugEvent:
        self._last_binary = binary
        self.backend.attach(binary)
        self.backend.input_feeder = self
        entry_bps: list[int] = []
        if stop_at_entry and self.traversal is not None:
            main_nid = self.sidecar.funcdef_nid("main")
            if main_nid > 0:
                bp = DebugBreakpoint(
                    bp_id=-self._temp_seq - 1,
                    kind=BreakpointKind.AST_NODE,
                    node_nid=main_nid,
                    location="main#entry",
                )
                self._temp_seq += 1
                native = self.backend.set_breakpoint(bp)
                bp.native_ids = native
                self.bps[bp.bp_id] = bp
                entry_bps.append(bp.bp_id)
        stop = self.backend.run(timeout=timeout)
        for bp_id in entry_bps:
            bp = self.bps.pop(bp_id, None)
            if bp is not None:
                self.backend.remove_breakpoint(bp)
        return self._on_native_stop(stop, is_first=True)

    def restart(self, binary=None, timeout: float = 60.0) -> DebugEvent:
        """Tear down the current run and relaunch the same program from a
        fresh backend (used by the GUI Rerun button). User breakpoints are
        preserved (their native ids die with the old backend and are re-armed
        after the relaunch); transient + temp bps are dropped."""
        from cpdb.backends.base import factory

        saved = {
            bp_id: bp
            for bp_id, bp in self.bps.items()
            if bp_id > 0
        }
        try:
            self.backend.terminate()
        except Exception:
            pass
        self.backend = factory()
        self.events.clear()
        self.bps.clear()
        self._temp_seq = 0
        self.running = False
        self._stop_seq = 0
        self.last_stop = None
        self.last_expr = None
        self._last_expr_sig = None
        self.step_reason = ""
        # Preserved bps keep their IDs; never hand out one of them again.
        if saved:
            self._bp_seq = max(self._bp_seq, max(saved) + 1)
        if self.traversal is not None:
            self.traversal.reset()
        self._inbuf.clear()
        self._frames = []
        self._tree = {}
        self._tree_order = []
        self._var_snap = {}
        self._frame_loc_cache = {}
        self._frame_loc_fns = {}
        self._frame_loc_depth = 0
        self._decisions.clear()
        self._bindings.clear()
        self._call_events.clear()
        self._fn_totals.clear()
        self._prev_ctx = None
        ev = self.launch(binary or self._last_binary, timeout=timeout)
        for bp in saved.values():
            bp.native_ids = []
            if bp.enabled:
                self._arm_source_bp(bp)
            self.bps[bp.bp_id] = bp
        return ev

    def resume(self, timeout: float = 60.0, hint: bool = False) -> DebugEvent:
        if self._native_exited():
            return self._exited_event()
        self.running = True
        try:
            stop = self.backend.continue_run(timeout=timeout, hint=hint)
            # `_on_native_stop` updates traversal/Insight state and temporarily
            # stores the raw backend stop in `last_stop`; only publish the final
            # DebugEvent + `running=False` under the lock Pause reads.
            ev = self._on_native_stop(stop)
            self._publish_stop(ev)
            return ev
        except BaseException:
            with self._state_lock:
                self.running = False
            raise

    def _publish_stop(self, ev: DebugEvent) -> None:
        """Atomically publish the completed stop to stepping/Pause readers."""
        with self._state_lock:
            self.last_stop = ev
            self.running = False
            self._stop_seq += 1

    def pause(self, timeout: float = 10.0) -> DebugEvent | None:
        """Interrupt a running inferior and wait for it to stop.

        Safe to call from another thread while a ``resume()``/``step_*`` is in
        flight (the GUI submit-worker). Delivers SIGSTOP / ``process
        interrupt`` without reading the driver's output; the blocked
        ``continue_run`` then surfaces a SIGNAL stop, which the run thread
        folds into a normal event. Returns the recorded stop event once the
        run has wound down, or None when nothing was running (or the stop
        didn't arrive in time).
        """
        with self._state_lock:
            if not self.running or self.backend is None:
                return None
            start_seq = self._stop_seq
        deadline = time.monotonic() + timeout
        last_sig = 0.0
        try:
            while time.monotonic() < deadline:
                with self._state_lock:
                    done = not self.running and self._stop_seq > start_seq
                    ev = self.last_stop if done else None
                if ev is not None:
                    return ev
                # Re-send SIGSTOP every half second while the inferior is still
                # running: a single delivery can lose the race (or get
                # swallowed); retrying is idempotent and guarantees the stop.
                if time.monotonic() - last_sig >= 0.5:
                    try:
                        self.backend.interrupt()
                    except Exception:
                        pass
                    last_sig = time.monotonic()
                time.sleep(0.05)
            return None
        finally:
            # On timeout too: a pended SIGSTOP would re-stop the next continue.
            self._clear_pending_sigstop()

    def _clear_pending_sigstop(self) -> None:
        """Consume a lingering SIGSTOP so the next continue actually runs.

        We pause by SIGSTOP-ing the inferior outside lldb, which turns into a
        stop lldb reports receive. But the kernel keeps the SIGSTOP pending
        delivery: continuing afterwards can re-stop the process *immediately*,
        which swamps the run (a long silent continue then never reaches its
        exit banner). SIGCONT-ing once after the stop drains that pending
        delivery — harmless while stopped, and the debugger's next continue
        resumes straight into the code.
        """
        if self.backend is None:
            return
        pid = getattr(getattr(self.backend, "process", None), "pid", None)
        if not pid:
            return
        try:
            os.kill(pid, signal.SIGCONT)
        except (OSError, PermissionError, ProcessLookupError):
            pass

    # -- stepping ---------------------------------------------------------
    def _entry_step(self, nid: int) -> StopTarget | None:
        """If `nid` is a function-definition entry stop, return a target at the
        function's first statement (stepping "over" an entry = start executing
        the body)."""
        info = self.model.info_of(nid) if self.model is not None else None
        if info is None or not info.is_function:
            return None
        name = getattr(info.node, "name", None) or ""
        steps = [s for s in self._steps.values() if s.get("function") == name]
        if not steps:
            return None
        first = steps[0]["nid"]
        return StopTarget(reason="step", candidates=[StopCandidate(name, first)])

    def _caller_target(self) -> StopTarget | None:
        """Tracers in the caller frame, for step-out / terminator step-over.

        The static traversal cannot see native frames: stepping out of a leaf
        (or over `return`) previously armed no breakpoints at all and ran the
        process to exit. The caller's current tracer marks the call site, so
        arm its structural successor plus any later statements in that frame.
        """
        frames = self._frames or []
        if len(frames) < 2 or self.traversal is None:
            return None
        caller = frames[1]
        cands: list[StopCandidate] = []
        seen: set[tuple[str, int]] = set()

        def add(nid: int, fn: str | None = None):
            if not isinstance(nid, int) or nid <= 0 or nid not in self._steps:
                return
            step = self._steps[nid]
            name = fn or step.get("function") or caller.function
            key = (name, nid)
            if key not in seen:
                seen.add(key)
                cands.append(StopCandidate(name, nid))

        if caller.tracer_nid > 0:
            nxt = self.traversal.successor(caller.tracer_nid)
            if nxt is not None:
                add(getattr(nxt, "nid", -1), getattr(nxt, "function", None))
            site = self._steps.get(caller.tracer_nid)
            if site:
                idx = site.get("index", -1)
                for step in self._steps.values():
                    if (
                        step.get("function") == site.get("function")
                        and step.get("index", -1) > idx
                    ):
                        add(step["nid"], step.get("function"))
        if not cands:
            for step in self._steps.values():
                if step.get("function") == caller.function:
                    add(step["nid"], step.get("function"))
        if not cands:
            return None
        return StopTarget(reason="step-out", candidates=cands)

    def _current_nid(self) -> int:
        n = self.traversal.state.nid
        if n > 0:
            return n
        fn = self.traversal.state.function
        steps = [s for s in self._steps.values() if s.get("function") == fn]
        if not steps:
            steps = [s for s in self._steps.values() if s.get("function") == "main"]
        return steps[0]["nid"] if steps else -1

    def _exited_event(self) -> DebugEvent:
        ev = DebugEvent()
        ev.kind = "process.exited"
        ls = self.last_stop
        ev.node_nid = getattr(ls, "nid", None) or getattr(ls, "node_nid", None)
        return ev

    def step_over(self, timeout: float = 60.0) -> DebugEvent:
        if self._native_exited():
            return self._exited_event()
        nid = self._current_nid()
        target = self._entry_step(nid) or self.traversal.step_over(nid)
        step = self.sidecar.step(nid) or {}
        if (
            step.get("kind") in ("Return", "Break", "Continue", "Raise")
            or getattr(target, "reason", "") == "step-out"
            or not target.candidates
        ):
            # A terminator (or end of function) has no same-height successor;
            # resume into the caller instead of running to process exit.
            target = self._caller_target() or target
        return self._arm_and_resume(target, timeout)

    def step_into(self, timeout: float = 60.0) -> DebugEvent:
        if self._native_exited():
            return self._exited_event()
        nid = self._current_nid()
        target = self._entry_step(nid) or self.traversal.step_into(nid)
        return self._arm_and_resume(target, timeout)

    def step_out(self, timeout: float = 60.0) -> DebugEvent:
        if self._native_exited():
            return self._exited_event()
        nid = self._current_nid()
        target = self._entry_step(nid) or self._caller_target()
        if target is None:
            target = self.traversal.step_out(nid)
        return self._arm_and_resume(target, timeout)

    def _native_exited(self) -> bool:
        ls = self.last_stop
        if ls is None:
            return False
        reason = getattr(ls, "reason", None) or getattr(ls, "stop_reason", None)
        return reason == StopReason.EXIT or getattr(ls, "kind", None) == "process.exited"

    def _arm_and_resume(self, target: StopTarget, timeout: float) -> DebugEvent:
        temp_ids = []
        for cand in target.candidates:
            bp = DebugBreakpoint(
                bp_id=-(self._temp_seq + 1),
                kind=BreakpointKind.AST_NODE,
                node_nid=cand.nid,
                location=f"{cand.function}#{cand.nid}",
            )
            self._temp_seq += 1
            native = self.backend.set_breakpoint(bp)
            bp.native_ids = native
            self.bps[bp.bp_id] = bp
            temp_ids.append(bp.bp_id)
        try:
            return self.resume(timeout=timeout)
        finally:
            # A failing resume (dead backend, unsupported kwarg, ...) must not
            # leave traps armed; never mask the original exception here.
            for bp_id in temp_ids:
                bp = self.bps.pop(bp_id, None)
                if bp is not None:
                    try:
                        self.backend.remove_breakpoint(bp)
                    except Exception:
                        pass

    # -- stop translation -------------------------------------------------
    def _on_native_stop(self, stop, is_first: bool = False) -> DebugEvent:
        self.last_stop = stop
        ev = DebugEvent()
        ev.node_nid = stop.nid
        ev.stop_reason = stop.reason
        ev.pc = getattr(stop, "pc", None)
        if stop.reason == StopReason.EXIT:
            ev.kind = "process.exited"
            ev.exit_code = stop.address or 0
            # Unwind every frame we know about: runs that leave the innermost
            # function without an intermediate stop otherwise swallow each
            # return in a single program-exit event.
            frames = list(self._frames)
            if not frames:
                last_fn = (
                    (self.traversal.state.function if self.traversal else "")
                    or ""
                )
            else:
                last_fn = frames[0].function
                n = len(frames)
                for i, f in enumerate(frames):
                    self._bump("exit", f.function)
                    target = frames[i + 1].function if i + 1 < n else "(program exit)"
                    self._log_call("return", f.function, f"to {target}", n - i)
            if last_fn:
                self._log_call("exit", last_fn, "program exit", 0)
        elif stop.reason == StopReason.SIGNAL:
            ev.kind = "signal"
        else:
            ev.kind = "process.stopped"
            ev.expr_nid = None
            ev.expr_value = None
            if self.traversal is not None and stop.nid > 0:
                prev_nid = self.traversal.state.nid
                self.traversal.on_stop(
                    stop.nid,
                    reason="step" if stop.reason == StopReason.BREAKPOINT else "signal",
                )
                self.step_reason = self.traversal.state.reason
                self._capture_expr(ev, prev_nid)
            self.refresh_frames()
            self._record_call_level()
        self.events.append(ev)
        return ev

    _VALUED_STEP_KINDS = {"If", "While", "For", "Assign"}

    def _capture_expr(self, ev, prev_nid: int):
        """Attach the last completed valued statement's (nid, value).

        ``cpdbd_val``/``cpdbd_val_nid`` are written as each valued statement
        (If/While condition, local assignment) executes, i.e. after the
        statement's own step tracer paused the program.  The value readable
        now is therefore the *last valued statement that ran* — the decision
        (condition truth, or the ``x := v`` that was just stored) that led to
        this stop.  The tag records exactly which step produced it, so a stale
        global can never be mislabeled.
        """
        try:
            if prev_nid <= 0:
                return
            rd = getattr(self.backend, "read_expr_value", None)
            if not callable(rd):
                return
            tagged = rd()  # (nid, value[, seq]); None if there is no tracing
            if not tagged:
                return
            if len(tagged) == 3:
                v_nid, v, seq = tagged
            else:
                v_nid, v = tagged[:2]
                seq = None  # older binary: fall back to (nid, value, prev_nid)
            if v_nid <= 0:
                return
            st = self.sidecar.step(v_nid)
            if not st or st.get("kind") not in self._VALUED_STEP_KINDS:
                return
            v = self._signed_expr_value(v, st)
            ev.expr_nid = v_nid
            ev.expr_value = v
            self.last_expr = {"nid": v_nid, "value": v}
            # A new stop can still read the same tag (pauses, signals, repeated
            # renders).  `seq` distinguishes a genuine re-execution (same nid
            # and value in a loop) from a stale read; older binaries without
            # the counter fall back to (nid, value, prev_nid).
            sig = (seq, v_nid, v) if seq is not None else (v_nid, v, prev_nid)
            fresh = sig != self._last_expr_sig
            self._last_expr_sig = sig
            if fresh:
                self._record_decision(v_nid, v, st)
        except Exception:
            pass

    def _signed_expr_value(self, value: int, st: dict) -> int:
        """Reinterpret an i64 trace word as a signed CPyte integer.

        Narrow signed values arrive sign-extended from the compiler hook; an
        i64 local, however, is stored verbatim and lldb prints its bit pattern
        as an unsigned hex word.  The sidecar box type tells us which reading
        is correct (conditions have no name and are always 0/1).
        """
        if value < (1 << 63):
            return value
        name = st.get("name")
        if not name:
            return value
        t = str(st.get("type") or "").lower()
        if not t:
            for box in self.sidecar.boxes(st.get("function") or ""):
                if box.get("name") == name:
                    t = str(box.get("type") or "").lower()
                    break
        if t in _SIGNED_INT_TYPES:
            return value - (1 << 64)
        return value

    def _record_decision(self, nid: int, v: int, st: dict) -> None:
        """Append one valued-statement verdict to the Insight decision trail.

        Assignments to a named local also append to that name's binding
        history, so reuses of a variable accumulate *all* its values instead
        of silently overwriting the previous one.
        """
        # Attribute the verdict to the step that *produced* it, not to the
        # frame that happened to be current when the value was read.
        fn = st.get("function") or (
            self.traversal.state.function if self.traversal else ""
        )
        name = st.get("name")
        self._decisions.append(
            {
                "fn": fn,
                "nid": nid,
                "kind": st.get("kind", ""),
                "name": name,
                "value": v,
                "line": st.get("line"),
                "file": st.get("file"),
            }
        )
        if st.get("kind") == "Assign" and name:
            key = (fn, name)
            self._bindings.setdefault(key, []).append(
                {
                    "value": v,
                    "nid": nid,
                    "line": st.get("line"),
                    "kind": "Assign",
                    "type": st.get("type", ""),
                }
            )

    def _record_call_level(self) -> None:
        """Log a call/return transition when the innermost frame changes.

        Driven by the call-stack depth (not just the function name), so
        recursion — where name stays the same but depth grows/shrinks — is
        tracked as enter/return too.
        """
        if not self._frames:
            return
        fn = self._frames[0].function
        depth = len(self._frames)
        prev = self._prev_ctx
        self._prev_ctx = (fn, depth)
        if prev is None:
            self._bump("enter", fn)
            self._log_call("enter", fn, "(program entry)", depth)
            return
        pfn, pdepth = prev

        def norm(f):
            return f or ""

        if norm(fn) == norm(pfn):
            if depth > pdepth:
                self._bump("enter", fn)
                self._log_call("enter", fn, "recursion", depth)
            elif depth < pdepth:
                self._bump("exit", fn)
                target = self._frames[1].function if len(self._frames) > 1 else ""
                self._log_call("return", fn, f"to {target}".strip(), depth)
            return
        if depth > pdepth:
            self._bump("enter", fn)
            self._log_call("enter", fn, f"from {pfn}".strip(), depth)
        elif depth < pdepth:
            # Returning from the callee into a different function: the event
            # belongs to the frame being popped (`pfn`), not the caller we
            # just landed in.
            self._bump("exit", pfn)
            self._log_call("return", pfn, f"to {fn}".strip(), depth)
        else:
            self._log_call("switch", fn, f"from {pfn}".strip(), depth)

    def _bump(self, kind: str, fn: str) -> None:
        t = self._fn_totals.setdefault(fn, {"enter": 0, "exit": 0, "params": []})
        t[kind] = t.get(kind, 0) + 1
        if kind == "enter":
            params = self._params_of(fn)
            if params and not t["params"]:
                t["params"] = list(params)

    def _log_call(self, kind: str, fn: str, other: str, depth: int) -> None:
        self._call_events.append(
            {
                "seq": len(self._call_events) + 1,
                "kind": kind,
                "fn": fn,
                "other": other,
                "depth": depth,
            }
        )

    def step_expr(self) -> tuple | None:
        """(nid, raw value) of the last valued step, or None."""
        return (self.last_expr["nid"], self.last_expr["value"]) if self.last_expr else None

    # -- insight -----------------------------------------------------------
    def variable_history(self, fn: str | None = None) -> dict:
        """Per-name assignment history for `fn` (order of execution).

        Reuses accumulate here: ``x`` bindings list *every* captured value so
        an earlier value is never hidden by a later one.
        """
        if fn is None:
            fn = self.traversal.state.function if self.traversal else ""
        return {n: list(h) for (f, n), h in self._bindings.items() if f == fn}

    def decision_trail(self) -> list[dict]:
        """Every captured valued-statement verdict, in execution order."""
        return list(self._decisions)

    def call_ledger(self) -> list[dict]:
        """Call/return transitions observed while stepping, in order."""
        return list(self._call_events)

    def function_ledger(self) -> dict:
        """Per-function totals: entries, exits, and (static) parameter names."""
        return {
            fn: {
                "enter": t.get("enter", 0),
                "exit": t.get("exit", 0),
                "params": list(t.get("params", [])),
            }
            for fn, t in self._fn_totals.items()
        }

    def insight(self, fn: str | None = None) -> dict:
        """Structured Insight dump for CLI/GUI rendering under one roof."""
        if fn is None:
            fn = self.traversal.state.function if self.traversal else ""
        return {
            "function": fn,
            "history": self.variable_history(fn),
            "decisions": list(self._decisions),
            "calls": list(self._call_events),
            "functions": self.function_ledger(),
        }

    # -- call stack + recursion tree -------------------------------------
    def refresh_frames(self):
        """Rebuild the live call stack from the backend backtrace (if any)
        and fold it into the cumulative recursion tree."""
        functions = self.sidecar.load().get("functions", [])

        def user_nid(name):
            for f in functions:
                if f["name"] == name:
                    return f.get("funcdef_nid", 0)
            return 0

        lines = []
        read_bt = getattr(self.backend, "read_backtrace", None)
        if callable(read_bt):
            try:
                lines = read_bt()
            except Exception:
                lines = []
        self._frames = parse_backtrace(lines or [], user_nid)
        if (
            not self._frames
            and self.traversal is not None
            and self.traversal.state.function
        ):
            fn = self.traversal.state.function
            self._frames = [
                CallFrame(depth=0, function=fn, nid=user_nid(fn) or -1,
                          tracer_nid=self.traversal.state.nid)
            ]
        self._update_call_tree()
        self._capture_frame_loc_addrs()
        return self._frames

    def call_stack(self) -> list[CallFrame]:
        """Live call stack, innermost first (frame #0 = current function)."""
        if not self._frames:
            self.refresh_frames()
        return self._frames

    def _update_call_tree(self):
        """Grow the cumulative recursion tree from the current path.

        Tree nodes are keyed by (function, depth); a function called N times
        deep ("fib → fib → fib") shows as N stacked nodes, each with a visit
        count. `current` marks the path of the most recent stop.
        """
        if not self._frames:
            return
        for node in self._tree.values():
            node["current"] = False
        path = list(reversed(self._frames))  # root (main) first
        parent_key = None
        counts: dict[str, int] = {}
        for depth, fr in enumerate(path):
            counts[fr.function] = counts.get(fr.function, 0) + 1
        for depth, fr in enumerate(path):
            key = (fr.function, depth)
            node = self._tree.get(key)
            if node is None:
                node = {
                    "function": fr.function,
                    "depth": depth,
                    "visits": 0,
                    "current": False,
                    "rec_depth": 0,
                    "parent_key": None,
                    "tracer_nid": fr.tracer_nid,
                }
                self._tree[key] = node
                self._tree_order.append(key)
            node["parent_key"] = parent_key
            node["current"] = True
            node["rec_depth"] = counts[fr.function]
            node["visits"] += 1
            parent_key = key

    def recursion_tree(self) -> list[dict]:
        """Render the recursion tree (root-first) for the GUI/CLI.

        Reading this is side-effect free: visit counts are advanced once per
        native stop by ``refresh_frames``, not by every GUI repaint.
        """
        rows = []
        for key in self._tree_order:
            n = self._tree[key]
            rows.append(
                {
                    "function": n["function"],
                    "depth": n["depth"],
                    "visits": n["visits"],
                    "rec_depth": n["rec_depth"],
                    "current": n["current"],
                }
            )
        return rows

    def _current_recursion(self) -> int:
        path = list(reversed(self._frames))
        fn = path[-1].function if path else ""
        return sum(1 for fr in path if fr.function == fn) if fn else 0

    # -- var reading ------------------------------------------------------
    def read_locals(self, depth: int = 1) -> list[DebugVariable]:
        """Read the current function's locals through its debug box.

        Each variable carries ``status`` ('new' | 'changed' | 'same') and an
        optional ``prev_value`` diffed against the previous read.
        """
        fn = self.traversal.state.function if self.traversal else ""
        return self._read_box(fn, track=True)

    def _read_box(self, fn: str, track: bool = True, ordinal: int = 0,
                 frame_addr: dict[str, int] | None = None) -> list[DebugVariable]:
        """Decode one function's live locals from its ``cpdbd_box_<fn>`` global
        (``frame_addr=None``) or from a captured per-frame address map.

        ``track=True`` diffs per (fn#ordinal) against the previous read, so a
        recursive call entering a new frame never marks the parent's locals
        as "changed": the diff is scoped to one stack ordinal.
        """
        if self.backend is None or not fn:
            return []
        slots = self.sidecar.boxes(fn)
        if not slots:
            return []
        cells: dict[str, int] = {}
        if frame_addr is None:
            addr = (
                self.backend.read_symbol_address(f"cpdbd_box_{fn}")
                if hasattr(self.backend, "read_symbol_address")
                else 0
            )
            if not addr:
                return []
            raw = self.backend.read_memory(addr, 8 * len(slots))
            if len(raw) < 8 * len(slots):
                return []
            for i, s in enumerate(slots):
                cell = int.from_bytes(raw[8 * i : 8 * i + 8], "little")
                if cell:
                    cells[s.get("name", "?")] = cell
        else:
            cells = frame_addr
        params = self._params_of(fn)
        out = []
        for slot in slots:
            name = slot.get("name", "?")
            cell = cells.get(name)
            if not cell:
                continue
            size = int(slot.get("size", 4))
            vraw = self.backend.read_memory(cell, size)
            if len(vraw or b"") < size:
                continue
            dv = decode_value(self.backend, cell, slot.get("type", ""), size=size)
            var = DebugVariable(
                name=name,
                value=dv,
                is_argument=name in params,
            )
            if track:
                key = f"{fn}#{ordinal}.{name}"
                prev = self._var_snap.get(key)
                if prev is None:
                    var.status = "new"
                elif prev[1] != var.value.display:
                    var.status = "changed"
                    var.prev_value = prev[1]
                else:
                    var.status = "same"
                self._var_snap[key] = (var.value.cpy_type, var.value.display)
            out.append(var)
        return out

    def _box_cells(self, fn: str) -> dict[str, int]:
        """Raw slot-address map currently held in this function's debug box."""
        if self.backend is None or not fn:
            return {}
        slots = self.sidecar.boxes(fn)
        if not slots or not hasattr(self.backend, "read_symbol_address"):
            return {}
        addr = self.backend.read_symbol_address(f"cpdbd_box_{fn}")
        if not addr:
            return {}
        raw = self.backend.read_memory(addr, 8 * len(slots))
        if len(raw) < 8 * len(slots):
            return {}
        cells: dict[str, int] = {}
        for i, s in enumerate(slots):
            cell = int.from_bytes(raw[8 * i : 8 * i + 8], "little")
            if cell:
                cells[s.get("name", "?")] = cell
        return cells

    def _capture_frame_loc_addrs(self) -> None:
        """Snapshot the current frame's box, bookkeeping per-frame slot
        addresses across calls/returns.

        Only the innermost frame's box is readable, but a parent's locals are
        frozen while a callee runs, so caching the addresses of whichever frame
        was innermost at each stop lets `read_frame_locals(i)` decode the
        *real* locals of any live frame. Ordinals shift with stack depth:
        an old entry at ordinal k moves to k + (prev_depth - depth) when the
        stack grows/shrinks; the current innermost frame always lands at 0.
        """
        if self.backend is None or not self._frames:
            return
        depth = len(self._frames)
        shift = self._frame_loc_depth - depth
        self._frame_loc_depth = depth
        new: dict[int, dict[str, int]] = {}
        new_fns: dict[int, str] = {}
        for k, fn in self._frame_loc_fns.items():
            nk = k - shift
            if 0 <= nk < depth:
                addrs = self._frame_loc_cache.get(k)
                if addrs:
                    new[nk] = addrs
                    new_fns[nk] = fn
        self._frame_loc_cache = new
        self._frame_loc_fns = new_fns
        fn0 = self._frames[0].function or ""
        cells = self._box_cells(fn0)
        if cells or fn0:
            self._frame_loc_cache[0] = cells
            self._frame_loc_fns[0] = fn0

    def read_frame_locals(self, frame_index: int = 0) -> dict:
        """Locals for the frame at `frame_index` in the live call stack.

        The compiler keeps a single debug box per function and refreshes it on
        every tracer, so the box itself only ever holds the INNERMOST frame's
        slot addresses. A cache populated at each stop (``_capture_frame_loc_addrs``)
        preserves each still-live frame's own addresses: parent locals are
        frozen while a callee runs, so decoding them from the captured map is
        exact. Frames that were skipped over without a stop (or that belong to
        a function with no locals) report an empty/unobserved frame.
        """
        frames = self.call_stack()
        if not frames:
            return {"index": 0, "fn": "", "note": "", "vars": []}
        if frame_index < 0 or frame_index >= len(frames):
            frame_index = 0
        fn = frames[frame_index].function or ""
        note = ""
        if frame_index == 0:
            vars_ = self._read_box(fn, track=True, ordinal=0)
        else:
            addrs = self._frame_loc_cache.get(frame_index)
            cache_fn = self._frame_loc_fns.get(frame_index)
            if cache_fn == fn:
                if addrs:
                    vars_ = self._read_box(fn, track=True, ordinal=frame_index,
                                          frame_addr=addrs)
                else:
                    vars_ = []
                    note = (
                        f"'{fn}' has no readable locals yet (its debug box was "
                        f"still empty when we last saw it current)"
                    )
            else:
                note = (
                    f"'{fn}' frame was skipped over without a stop; its box was "
                    f"overwritten before we could capture it"
                )
                vars_ = []
        return {
            "index": frame_index,
            "fn": fn,
            "note": note,
            "vars": vars_,
        }

    # -- heap / object model --------------------------------------------
    def _known_functions(self) -> list[str]:
        funcs = self.sidecar.load().get("functions")
        if not isinstance(funcs, list):
            return []
        return [f["name"] for f in funcs if isinstance(f, dict) and f.get("name")]

    def _read_cstr(self, ptr: int, cap: int = 128) -> str | None:
        try:
            data = self.backend.read_memory(ptr, cap)
        except Exception:
            return None
        if not data:
            return None
        end = data.find(b"\x00")
        if end >= 0:
            data = data[:end]
        try:
            return data.decode("utf-8", "replace")
        except Exception:
            return None

    def heap_view(self) -> list[dict]:
        """Thonny-style object cards: each live function's debug box, the
        value cells it points to, and any string buffer a ``str`` slot holds.

        Read-only, cursor-free decode of ``cpdbd_box_<fn>`` totals; no
        per-stop tracking. Cards carry address/kind/detail/slots.
        """
        cards: list[dict] = []
        if self.backend is None or not hasattr(self.backend, "read_symbol_address"):
            return cards
        seen_cells: set[int] = set()
        seen_boxes: set[int] = set()
        for fn in self._known_functions():
            slots = self.sidecar.boxes(fn)
            if not slots:
                continue
            try:
                box = self.backend.read_symbol_address(f"cpdbd_box_{fn}")
            except Exception:
                box = 0
            if not box:
                continue
            raw = self.backend.read_memory(box, 8 * len(slots))
            n = min(len(slots), len(raw) // 8)
            if box not in seen_boxes:
                seen_boxes.add(box)
                cards.append(
                    {
                        "address": box,
                        "kind": "box",
                        "detail": f"cpdbd_box_{fn} · {n} slot(s)",
                        "slots": [s.get("name", "?") for s in slots[:n]],
                    }
                )
            for i, slot in enumerate(slots[:n]):
                cell = int.from_bytes(raw[8 * i : 8 * i + 8], "little")
                if not cell or cell in seen_cells:
                    continue
                t = slot.get("type", "")
                size = int(slot.get("size", 4))
                if t.lower() in ("str", "char*"):
                    ptr = int.from_bytes(self.backend.read_memory(cell, 8), "little")
                    s = self._read_cstr(ptr) if ptr else None
                    detail = f"{fn}.{slot.get('name','?')} -> '{s}'" if s is not None else (
                        f"{fn}.{slot.get('name','?')}  <unreadable str>"
                    )
                    kind = "str"
                    card_addr = ptr or cell
                else:
                    dv = decode_value(self.backend, cell, t, size=size)
                    kind = dv.cpy_type
                    detail = f"{fn}.{slot.get('name','?')} = {dv.display}"
                    if dv.status == ValueStatus.ERROR:
                        detail = f"{fn}.{slot.get('name','?')}  <unreadable>"
                    card_addr = cell
                seen_cells.add(card_addr)
                cards.append(
                    {
                        "address": card_addr,
                        "kind": kind,
                        "detail": detail,
                        "slots": [],
                    }
                )
        cards.sort(key=lambda c: c["address"] or 0)
        return cards

    def watch(self, expressions: list[str]) -> list[dict]:
        """Evaluate `expressions` against the *current* frame's locals.

        Only names in this frame's box resolve (CPyte ints as Python ints,
        strings as Python strs), so expressions like ``n + 1`` or
        ``len(s) > 3`` work; subexpressions a frame can't name are reported
        as not evaluable at this stop. Pure Python eval, gated off imported
        builtins.
        """
        fn = self.traversal.state.function if self.traversal else ""
        env: dict[str, object] = {}
        for v in self._read_box(fn, track=False):
            raw = getattr(v.value, "raw", None)
            env[v.name] = raw if isinstance(raw, int) else v.value.display
        ns = {
            "__builtins__": {
                "abs": abs,
                "min": min,
                "max": max,
                "len": len,
                "str": str,
                "int": int,
                "float": float,
                "round": round,
            }
        }
        out = []
        for e in expressions:
            e = (e or "").strip()
            if not e:
                continue
            try:
                val = eval(e, ns, env)  # noqa: S307 - debugger-local, whitelisted
            except Exception:
                out.append(
                    {"expr": e, "value": "(not evaluable at this stop)", "type": ""}
                )
                continue
            out.append({"expr": e, "value": repr(val), "type": type(val).__name__})
        return out

    def has_line(self, file: str, line: int) -> bool:
        """True when at least one step node sits at `file`:`line`."""
        return any(
            s.get("file") == file and s.get("line") == line
            for s in self._steps.values()
        )

    def _params_of(self, fn: str) -> list:
        for f in self.sidecar.load().get("functions", []):
            if f["name"] == fn:
                return f.get("params", [])
        return []

    @staticmethod
    def _format_int(v: int, size: int = 8) -> str:
        if v == 0:
            return "0"
        bits = size * 8
        if -(1 << (bits - 1)) <= v < 1 << (bits - 1):
            return str(v)
        return hex(v & ((1 << bits) - 1))

    # -- breakpoints (user) ----------------------------------------------
    def _source_nids(self, file: str, line: int) -> list[int]:
        return sorted(
            s["nid"]
            for s in self._steps.values()
            if s.get("file") == file and s.get("line") == line
        )

    def _arm_source_bp(self, bp: DebugBreakpoint) -> None:
        """Arm native AST traps for every step node at the bp's source line.

        Used both at add-time and when a disabled breakpoint is re-enabled or
        a preserved breakpoint is re-homed after ``restart()`` (the native
        ids are per-backend and die with the old one).
        """
        nids = self._source_nids(bp.file, bp.line)
        bp.node_nid = nids[0] if nids else -1
        bp.native_ids = []
        for nid in nids:
            b2 = DebugBreakpoint(
                bp_id=-self._temp_seq - 1,
                kind=BreakpointKind.AST_NODE,
                node_nid=nid,
            )
            self._temp_seq += 1
            bp.native_ids += self.backend.set_breakpoint(b2)

    def add_source_breakpoint(self, file: str, line: int) -> DebugBreakpoint:
        bp = DebugBreakpoint(
            bp_id=self._bp_seq,
            kind=BreakpointKind.SOURCE,
            location=f"{os.path.basename(file)}:{line}",
            file=file,
            line=line,
        )
        self._bp_seq += 1
        self._arm_source_bp(bp)
        self.bps[bp.bp_id] = bp
        return bp

    def set_breakpoint_enabled(self, bp_id: int, enabled: bool) -> DebugBreakpoint | None:
        """Disable/delete only the *native* traps while keeping the source bp;
        re-enable re-arms them. Disabled bps no longer stop the program."""
        bp = self.bps.get(bp_id)
        if bp is None or bp.enabled == enabled:
            return bp
        bp.enabled = enabled
        if enabled:
            self._arm_source_bp(bp)
        else:
            if self.backend is not None:
                self.backend.remove_breakpoint(bp)
            bp.native_ids = []
        return bp

    def remove_breakpoint(self, bp_id: int) -> bool:
        bp = self.bps.pop(bp_id, None)
        if bp is None:
            return False
        if self.backend is not None:
            self.backend.remove_breakpoint(bp)
        return True

    def clear_transient_bps(self):
        for bp_id in [b for b in self.bps if b < 0]:
            bp = self.bps.pop(bp_id)
            self.backend.remove_breakpoint(bp)

    def continue_to_line(self, file: str, line: int) -> DebugEvent | None:
        """Run until any step node at `file`:`line` executes (run-to-cursor).

        Arms a *transient* AST breakpoint on every node at the line, resumes,
        then removes the temp breakpoints as soon as the program stops again.
        Returns None when no tracer exists on that line (nothing to arm).
        """
        nids = sorted(
            s["nid"]
            for s in self._steps.values()
            if s.get("file") == file and s.get("line") == line
        )
        if not nids:
            return None
        for nid in nids:
            b2 = DebugBreakpoint(
                bp_id=-self._temp_seq - 1,
                kind=BreakpointKind.AST_NODE,
                node_nid=nid,
            )
            self._temp_seq += 1
            b2.native_ids = self.backend.set_breakpoint(b2)
            self.bps[b2.bp_id] = b2
        try:
            return self.resume()
        finally:
            self.clear_transient_bps()

    def kill(self):
        try:
            self.backend.terminate()
        finally:
            # Without an explicit EXIT stop, a later step_* would drive the
            # dead backend and stall for tens of seconds (the same class of
            # bug the post-exit guard was added for).
            with self._state_lock:
                ev = self._exited_event()
                ev.exit_code = getattr(self.last_stop, "exit_code", 0) or 0
                self._publish_stop(ev)
