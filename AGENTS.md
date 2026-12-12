# Agent notes for WEW-cpdb

## What this is
CPDB: an AST-native debugger middle layer for the CPyte compiler. The
compiler emits a normal AOT binary with `cpdbd_` tracer stubs (plus a boxed
instance of `cpdbd_node`), and this repo builds an AST model + a sidecar
(`.cpdb.json`) that let the session step by source statements.

Compiler debug metadata lives in the WEW source tree (see `cpyte/bytecoding.py`).
This repo consumes it; DO NOT edit compiler internals from here.

## Build / test
cpyte is pip-installed as an editable package into the project venv
(`/Users/main/PycharmProjects/WEW`, package at `source/cpyte`); its public API
(`cpyte.parse_and_analyze`, `cpyte.emit_program`, `cpyte.run_aot`) is imported
only via `import cpyte` — never through cpyte's internal modules. Run tests
with the repo on PYTHONPATH:

```sh
PYTHONPATH=/Users/main/PycharmProjects/WEW-cpdb \
  /Users/main/PycharmProjects/WEW/.venv/bin/python -m pytest tests -q
```

- Pure unit tests (values, ELF parser, GUI helpers) run on any host.
- End-to-end tests (`test_session_e2e.py`) build a real binary and drive
  lldb; they `skipIf` lldb is missing. Fast (~13 s for all five): the e2e
  input/exit tests no longer stall (see stdin note below). Rerun in isolation
  if a one-off entry-stop assert fails.
- Fuzz campaign (`tools/fuzz.py`): `fuzz_elf` (mutated real clang ELF +
  random bytes), `fuzz_backtrace`, `fuzz_bp_spec`, `fuzz_sidecar`,
  `fuzz_decode` run anywhere; `fuzz_session` builds fib and drives a real
  lldb session with a randomized step/continue/watch read mix (3% restart up
  to 3×, per-command >5 s stall detection, capped at 600 actions/run). Run:
  `PYTHONPATH=$PWD /Users/main/PycharmProjects/WEW/.venv/bin/python tools/fuzz.py --iter N --seed S`.

Individual module syntax check: `python -m py_compile <file>`.

## Expression-value tracing (Thonny-style)
`cpdb/compiler_hooks.py` monkeypatches `cpyte.bytecoding.LLVM` at
`import cpdb.compiler` time (gated on ``self.debug_instrument`` = cpdb
debug builds only; plain cpyte compiles are untouched). It adds three globals —
`cpdbd_val_nid` (i32), `cpdbd_val` (i64) and `cpdbd_val_seq` (i64, bumped on
every store) — and writes them as each *valued* statement executes, i.e. AFTER
that statement's own step tracer paused the program:
- `if`/`while` conditions — the exact i1 truth value the branch consumed
  (per evaluation, so loop heads update per iteration); `x = <expr>` (RHS)
  for Variable targets. `_dbg_pending` (set/cleared by the wrapped
  `_dbg_emit_tracer`) matches the tracer's node to decide what to store.
  Never re-emit the condition to capture it: that duplicates `input()`/call
  side effects and can record a different verdict. `_dbg_store_val` sign-
  extends narrow signed ints (`sext`), zero-extends i1/unsigned (`zext`).
- Assignments are emitted through cpyte's module-level `_EMIT_REGISTRY`, not
  the class attribute — patching `LLVM.emit_assign` alone is ineffective
  (`_emit_recursive` dispatches via the registry). Must set
  `cpyte.bytecoding._EMIT_REGISTRY[mod.Assign]` too.
- Version-guarded/idempotent install, non-fatal (silently off).
- Semantics: the value readable at any stop is the LAST completed valued
  statement (`cpdbd_val`/`cpdbd_val_nid`), tagged with the producing nid.
  It is the decision (condition truth, or the `x := v` just stored) that led
  to the current stop. Session attaches it to the stop event only when the
  tag's step kind ∈ {If, While, For, Assign}; 0/absent tags are dropped.
  The raw i64 word is re-signed using the step's box type (`i64`/`int` etc.)
  before display, so `-1` never appears as `18446744073709551615`; unsigned
  types stay unsigned. Accessors: `session.step_expr()` → `(nid, value)` |
  None; `ev.expr_nid` / `ev.expr_value`; CLI `--echo-stops` prints
  `← nid kind: value = v`; GUI status line appends `expr→v`.

## Insight: reuse history · decisions · call/return ledger
- Problem: cpyte boxes one slot per unique var name (`_dbg_box_slots`), so
  reusing a name overwrites memory — cpdb alone cannot see the old value.
  Insight captures history CPDB-side from assignment verdicts, reusing the
  already-read `step_expr()` verdicts and the already-per-stop backtrace
  `_frames` (the trace read now also includes the `cpdbd_val_seq` counter).
- `compiler.py` `_step_target_name` adds a `name` key to Assign/VarDecl/For step
  records in the sidecar (`_is_for_dict` used at module level); named steps also
  carry `type` so a raw i64 trace word can be re-signed; unsigned types stay
  unsigned.
- Assign capture is a POST-STORE read-back: `compiler_hooks.emit_assign` calls
  the original assign, then `builder.load(locals[name])` + `_dbg_store_val`.
  (Re-emitting the RHS gave WRONG values for self-referential `x = x + 5` — it
  re-read x post-store → 15+5=20 — and would duplicate RHS side effects.)
- Session API: `variable_history(fn)` (list of {nid,value,line,kind} per name,
  reuse ACCUMULATES), `decision_trail()` (valued steps: kind/name/value/nid),
  `call_ledger()` (seq/kind(fn/enter/return/switch/exit)/fn/other/depth),
  `function_ledger()` (per-fn enter/exit/params). A verdict is attributed to
  the producing step's `function` (not the frame that happened to read it) and
  is recorded when `cpdbd_val_seq` changes (older binaries fall back to
  `(nid, value, prev_nid)`), so repaints/pauses do not duplicate it while a
  loop re-executing the same statement still accumulates every verdict.
  `_record_call_level` is depth-based (`len(frames)`), so
  recursion enter/return is tracked too; a return into a different function is
  logged against the popped callee. On process EXIT the session unwinds every
  known frame (`return f0 → f1 …` + `exit outer program exit`) so a run straight
  out of a nested function still logs each return.
- CLI `insight` / `ih`; GUI Insight panel (`insight_tv`, sections history ·
  decisions · call/return · per-function, reuse rows marked `#i (reused)`).
- `step_over` targets the next statement at the SAME nesting height
  (`TraversalEngine.next_logical`): never descends into a callee or a
  then/else branch of a different block (If/Try/Switch branches are distinct
  blocks in `_same_height_block`). Terminators (Return/Break/Continue/Raise)
  and end-of-function yield None → `step_over` degrades to `step_out`
  ("return if needed") — so step-over of `return n` at a recursive base case
  stops in the caller frame, and step-over of `result = fib(x)` runs the whole
  recursion through to the next statement, exactly once. `_caller_target()`
  uses the real native frame at `frames[1]` to arm that caller's successor
  (and later statements in the same function); `step_out` uses it too instead
  of resuming with no breakpoints and running to process exit.
- `session._native_exited()` guards `step_*` after the process exited: they
  return an EXIT DebugEvent immediately instead of hitting the dead backend
  (stepping an exited process previously spent ~38 s per command against a
  dead inferior). The guard reads the reason off `last_stop` AND tolerates the
  `DebugEvent` that `resume()`/`launch()` store there (it has `stop_reason`/
  `kind`, not `reason`); `resume()` and `continue_to_line` short-circuit the
  same way — the guard used to be dead code because `resume()` overwrote
  `last_stop` with the event, so never assign a plain event there without
  keeping the reason around.
- Thonny-differential features:
  - `session.pause(timeout=10)` interrupts a running inferior. lldb's
    `process interrupt` typed into the pty while `continue_run` owns the read
    loop did NOT land; the working path is `os.kill(pid, SIGSTOP)` on the
    inferior pid (captured by `run()` AND re-parsed from `continue_run` output,
    so it can't go stale), which debugserver/lldb turn into the pause banner the
    in-flight read loop already matches. `ptrace.interrupt()` is `os.kill(pid,
    SIGSTOP)` too. `base.DebugBackend.interrupt()` defaults to
    `break_execution()` (blocking). GUI Pause runs `make_request(session.pause)`
    and polls; it must NOT run through `_submit`/`_after_cmd` (that would
    double-process the stop or race the pty reader). Pause hardening: `pause()`
    re-fires `interrupt()` every 0.5 s until the stop lands (SIGSTOP retry is
    idempotent; a single delivery can lose the race), and `_clear_pending_sigstop`
    sends SIGCONT once after the stop (also on timeout) so no SIGSTOP stays
    pending to re-stop the NEXT continue instantly (otherwise a long silent
    continue never reaches its exit banner and the run read-loop times out into
    an UNKNOWN stop). `resume()` publishes `last_stop`/`running=False` and a
    monotonic `_stop_seq` under `_state_lock`; `pause()` waits for that seq to
    advance, so it cannot return a stale pre-resume stop (including on a failed
    resume). The master-pty write fallback was REMOVED from `interrupt()` —
    command bytes
    typed while a `continue` executes sit in lldb's line buffer until the run
    finishes AND ECHO back into the read loop, so only pipe mode (`proc.stdin`,
    no master) keeps it.
  - Breakpoint lifecycle: `set_breakpoint_enabled(bp_id, enabled)` disables by
    removing native traps and clearing `bp.native_ids` (reenable re-arms);
    `remove_breakpoint(bp_id)` deletes. lldb/ptrace `remove_breakpoint` fall
    back to `bp.native_ids` because source bps arm native traps through temp
    negative-id AST bps, not under `bp.bp_id`. `_arm_and_resume` disarms temp
    traps in `finally`, so a failed resume cannot leave them armed.
  - `session.restart(binary)` PRESERVES user breakpoints (snapshots bps with
    id>0, re-arms enabled ones after relaunch, and keeps `_bp_seq` above every
    preserved id). GUI single source-click cycles
    add → disable → enable; deletion is the Breakpoints panel Del button/Delete
    key. In the source pane a disabled bp renders "○" (tag `off`) vs "●"
    (tag `bp`).
  - `session.heap_view()` returns read-only object cards (box per live
    function's `cpdbd_box_<fn>`, value cells, `str`/`char*` buffers) sorted by
    address; `_read_cstr` is bounded at 128 bytes. Test: 4× `step_into` on fib
    yields `cpdbd_box_fib` + `cpdbd_box_main` + a `fib.n` cell.
  - CLI: `heap`/`hp`, `on ID`, `off ID` (plus the existing `d ID`).

## Backends
`cpdb.backends.base.factory()`: darwin→lldb, linux→ptrace, win32→win.
All backends implement `continue_run(state=None, *, timeout=60.0, hint=False)`
so `session.resume(timeout=..., hint=...)` works everywhere (backends that
cannot use `hint` still accept it). Windows backend has lifecycle implemented;
`set_breakpoint` / `remove_breakpoint` / `read_register` / `read_node_nid` are
`NotImplementedError` stubs.

## Conventions / known constraints
- Backend events: `DebugEvent.__init__` only takes `session`; `kind` is a
  class attribute or set afterwards. `OutputEvent` accepts `stream`/`text`
  kwargs.
- Breakpoint deletion on macOS lldb MUST use `breakpoint delete <number>`;
  `breakpoint delete --name` is unsupported there and silently left traps armed.
- `session.launch(binary, ..., stop_at_entry=True)` arms a `main#entry` temp
  breakpoint before `run`, so the session starts paused at main; it removes the
  temp bp after the first stop. (Without it, the process runs to exit
  unstopped and traversal stays nid -1.)
- `session.restart(binary=None)` builds a fresh backend (`factory()`),
  clears events/temp bps, resets traversal state and re-`launch`es the last
  binary (GUI Rerun button). User breakpoint IDs and enabled state survive;
  native trap IDs do not, so enabled ones are re-armed. `session.kill()` also
  publishes a synthetic EXIT stop so later `step_*` cannot hit a dead backend.
- Function-entry nids are NOT in `model.steps` (only statement steps are);
  `session._entry_step` maps an entry stop to the function's first statement.
  `_arm_and_resume` must arm funcdef-entry candidates (no `nid in steps` guard).
- CPyte int is i32/4 bytes, `bool`/`char` are i1/i8 (1 byte), and
  `float`/`double` lower to LLVM `double` (8 bytes); `str` is a `char*`.
  Locals live in `[K x i8*]` box slots holding alloca addresses (recorded
  `type`/`size` in the sidecar).
- Call stack: `session.call_stack()` drives lldb `thread backtrace` and folds a
  pending tracer nid into the next user frame; dyld/runtime frames dropped.
  `parse_backtrace` (pure fn in `session`/`cli`) turns raw lines into
  `CallFrame(depth, function, nid)` using module name = the function's nid
  symbol (verified format `frame #N: 0x… fib_dbg`fib + 68`). Frames include
  `function`+`nid` from the current traversal when lldb output is sparse.
- Recursion tree: `session.recursion_tree()` returns the current call path as
  nodes keyed `(function, depth)`, `depth` = position in root-first path,
  `rec_depth` = how many consecutive frames in the path are this function,
  `visits` = cumulative count (increments per call). CLI/GUI render indented.
- Var diff: `read_locals()` annotates each `DebugVariable` with
  `status` ∈ {`new`,`changed`,`same`} (snapshot keyed by function name,
  first read = all `new`); `changed` vars carry `prev_value` for display.
- Program input: `session.feed_input(text)`/`session.drain_input()` queue
  program-stdin lines. On macOS the lldb backend redirects the inferior's
  stdin to a REGULAR FILE it owns (`settings set target.input-path
  <tmp>/in.txt`, applied in `attach`, unlinked in `_teardown`), and flushes
  the queued lines into that file right before every `run`/`continue`
  (`_flush_input_queue`). Writing through the shared PTY or a FIFO is broken:
  bytes typed for the program sit in lldb's command queue (stall until a
  stray command piggy-backs later) and debugserver eats FIFO bytes written
  while the process is stopped. With the file, `input()` at EOF returns its
  EOF default (0/empty) instead of blocking forever, so the soft-input-hint
  path is effectively inert on a healthy run; nothing ever stalls.

## GUI gestures (verified in code; tk still needed for smoke)
- Source pane: single `<Button-1>` TOGGLES a breakpoint at the clicked line
  (deferred 220 ms via `self._src_click_job` so a `<Double-1>` cancels it and
  runs to cursor instead of toggling first). Run-to-cursor =
  `session.continue_to_line(file, line)` (arms transient negative-id AST bps on
  every step at that line, `resume()`, then `clear_transient_bps()`; None when
  the line has no tracer). `session.has_line(file, line)` guards both gestures.
  `self.src` shows 11 rows around the current line (`_src_lo` = first shown
  source line); clicks map text-line → source line via `_src_line_at`.
- Watch Expressions panel (`watch_tv`, PANEL_ORDER between Variables and
  Insight): `session.watch(names)` re-evals each expression against the
  CURRENT frame's box every stop. Only names in the frame's box resolve:
  ints come in as Python `int` (needs `decode_value`'s `raw=val` on the int
  branch), strs as Python `str`; whitelisted builtins only (`abs/min/max/
  len/str/int/float/round`). Unknown/unevalable → "(not evaluable at this
  stop)". `_refresh_watch()` repaints each `_refresh()`; the list persists
  across reruns.
- Per-frame locals: click a Call Stack row → `_frame_locals_index`, then
  `session.read_frame_locals(i)` decodes a *non-current* frame's box. Locals
  live in ONE box per function (cpdbd_box_<fn>), overwritten by its most
  recent tracer — so a parent frame must read from `_frame_loc_cache`, the
  per-stop snapshot of each frame's alloca addresses (captured by
  `_capture_frame_loc_addrs()`, keyed by stack ordinal, 0 = innermost). A
  frame skipped over without a stop or a function with a not-yet-written box
  yields an empty list plus a `note` (unguarded empty-window/skipped-over
  cases); the GUI appends `— {note}` to the Variables header. `_read_box(fn,
  track, ordinal, frame_addr)` is the shared decoder; `track=True` uses the
  per-frame diff key `f"{fn}#{ordinal}.{name}"` (a new recursive call no
  longer marks every var changed).

## Cross-check facts (verified)
- fib.cpy metadata: `funcdef_nid` fib=1 main=2; fib steps 9 (If) 10 11 12 22;
  main steps 3 (line 9) 4 (line 10).
- Verified stop sequence on fib: main(2) → 3 → fib(1) → 9 → 10 → 11 → 12 … → exit.
- Sidecar example box slots: `n:int@size4`, `b:i32`, `a:i32`.
- ELF fixture trick for parser tests on macOS:
  `clang -target x86_64-unknown-linux-gnu -c t.c -o t.o`.