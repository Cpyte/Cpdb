"""``cpy debug`` — the AST-first native debugger CLI.

Usage:
    python -m cpdb.cli [options] <file.cpy>

    python -m cpdb.cli --commands "b 9;n;n;n;p result;c" fib.cpy

Builds the program with tracer instrumentation (``cpdb.compiler.debug_build``),
launches it under the platform backend (lldb on macOS, ptrace on Linux, a
Debug-API stub on Windows) and gives you a read-eval loop over the AST-first
traversal engine: step over/into/out, continue, source breakpoints, and printing
of locals decoded from native memory.
"""

from __future__ import annotations

import argparse
import os
import sys

import cpyte

from cpdb.backends.base import factory
from cpdb.astmodel import build_ast_model
from cpdb.gui.app import parse_breakpoint_spec
from cpdb.model import EventKind, StopReason
from cpdb.session import CPDBSession, Sidecar
from cpdb.traverse import StopReason as TraverseReason


def _build_opts(p):
    p.add_argument("source", help="path to the .cpy program")
    p.add_argument("-o", "--out", help="output binary path (default: alongside source)")
    p.add_argument(
        "-O", "--opt", type=int, default=0, help="opt level (default 0 for debug)"
    )
    p.add_argument("--no-gc", action="store_true")
    p.add_argument("--no-userspace", action="store_true")
    p.add_argument(
        "--no-build", action="store_true", help="use existing <out> binary+sidecar"
    )
    p.add_argument(
        "--binary", help="path to an already-built debug binary (with --no-build)"
    )


def _run_opts(p):
    p.add_argument(
        "--commands", "-x", help="semicolon-separated commands to run non-interactively"
    )
    p.add_argument(
        "--input", action="append", default=[], metavar="LINE",
        help="lines fed to the program's stdin when it asks for input (repeatable)",
    )
    p.add_argument(
        "--quit-exit", action="store_true", help="exit 0 automatically after --commands"
    )
    p.add_argument(
        "--echo-stops", action="store_true", help="print state after every stop"
    )


HELP = """\
step over      <Enter> | n
step into      s
step out       u
continue       c | r
breakpoint     b [file:]LINE      (e.g. b 9, b fib.cpy:9)
delete bp      d ID
disable bp     off ID
enable bp      on ID
heap           heap | hp         (object cards: boxes + cells + strings)
locals         v
print var      p NAME
backtrace      bt                (live native call stack)
call tree      tree              (recursion/nesting tree)
insight        insight | ih      (full decision + reuse + call ledger)
input          in TEXT           (feed a line to the running program)
where          w
source         l
help           ? | h
quit           q
"""


def _print_outputs(session: CPDBSession):
    # poll() is the single source of backend output events; drain_output()
    # mirrors it and returning both would duplicate program output.
    for ev in session.backend.poll(0.0):
        text = getattr(ev, "text", None)
        if text and getattr(ev, "stream", "") != "exit":
            print(text, end="")


class DebugCLI:
    def __init__(self, session: CPDBSession, echo_stops=False):
        self.session = session
        self.echo = echo_stops
        self.human = os.environ.get("CALLER", "")

    # -- location helpers --------------------------------------------------
    def _loc(self, nid: int) -> str:
        st = self.session.sidecar.step(nid)
        if not st:
            return "?"
        f = os.path.basename(st.get("file") or "?")
        return f"{f}:{st.get('line', '?')}"

    def _status(self) -> str:
        tr = self.session.traversal
        nid = tr.state.nid
        fn = tr.state.function or ""
        return f"[{fn}] {self._loc(nid)} (nid {nid})"

    def _render_source(self, nid: int, width: int = 5) -> str:
        st = self.session.sidecar.step(nid)
        if not st:
            return ""
        file = st.get("file")
        line = st.get("line", 0)
        src = self.session.sidecar.source(file) if file else ""
        if not src:
            return "no source available"
        lines = src.splitlines()
        lo = max(0, line - width)
        hi = min(len(lines), line + width)
        out = [f"={os.path.basename(file or '?')}="]
        for i in range(lo, hi):
            mark = " ->" if i + 1 == line else "   "
            out.append(f"{mark} {i + 1:>4} {lines[i]}")
        return "\n".join(out)

    # -- commands ----------------------------------------------------------
    def run_cmd(self, raw: str):
        raw = raw.strip()
        if not raw or raw in ("n", ""):
            self._step_over()
        elif raw in ("s",):
            self._step_into()
        elif raw in ("u",):
            self._step_out()
        elif raw in ("c", "r", "continue"):
            self._continue()
        elif raw in ("bt", "backtrace"):
            self._backtrace()
        elif raw in ("tree",):
            self._tree()
        elif raw in ("heap", "hp"):
            self._heap()
        elif raw.startswith("in "):
            self._input(raw[3:].strip())
        elif raw.startswith("b"):
            self._break(raw)
        elif raw.startswith("off ") or raw.startswith("off"):
            self._set_bp_enabled(raw.replace("off", "", 1).strip(), False)
        elif raw.startswith("on ") or raw.startswith("on"):
            self._set_bp_enabled(raw.replace("on", "", 1).strip(), True)
        elif raw.startswith("d"):
            self._del_bp(raw)
        elif raw in ("v", "locals"):
            self._locals()
        elif raw.startswith("p "):
            self._print_var(raw[2:].strip())
        elif raw in ("insight", "ih"):
            self._insight()
        elif raw in ("w", "where"):
            print(self._status())
            self._trace()
        elif raw in ("l", "list"):
            print(self._render_source(self.session.traversal.state.nid))
        elif raw in ("?", "h", "help"):
            print(HELP)
        elif raw in ("q", "quit", "exit"):
            raise SystemExit(0)
        elif raw.startswith("x "):  # not a real cmd; harmless
            print("unknown command:", raw)
        else:
            print(f"unknown command {raw!r}; ? for help")

    # -- step / continue ---------------------------------------------------
    def _step_over(self):
        ev = self.session.step_over()
        self._after_stop(ev)

    def _step_into(self):
        ev = self.session.step_into()
        self._after_stop(ev)

    def _step_out(self):
        ev = self.session.step_out()
        self._after_stop(ev)

    def _continue(self):
        ev = self.session.resume(hint=True)
        self._after_stop(ev)

    def _after_stop(self, ev):
        _print_outputs(self.session)
        if ev.kind == "process.exited":
            print(f"-- program exited with code {ev.exit_code} --")
            raise _Exited()
        if self.echo:
            print(self._status())
            self._echo_value(ev)
            print(self._render_source(self.session.traversal.state.nid, width=2))
        else:
            print(self._status())

    def _echo_value(self, ev):
        val = getattr(ev, "expr_value", None)
        nid = getattr(ev, "expr_nid", None)
        if val is None or nid is None:
            return
        st = self.session.sidecar.step(nid)
        kind = (st or {}).get("kind", "")
        print(f"    ← {nid} {kind.lower()}: value = {val}")

    # -- insight -----------------------------------------------------------
    def _insight(self):
        data = self.session.insight()
        print(f"insight · {data['function'] or '?'}")
        hist = data["history"]
        if hist:
            print("  bindings (reused names accumulate):")
            for name in sorted(hist):
                for i, b in enumerate(hist[name]):
                    line = self._loc(b["nid"])
                    print(f"    {name} #{i} := {b['value']}  @ {line} · {b['kind']}")
        dec = data["decisions"]
        if dec:
            print(f"  decisions ({len(dec)}):")
            for d in dec[-40:]:
                where = self._loc(d["nid"])
                nm = f" {d['name']}" if d.get("name") else ""
                print(
                    f"    {where} {d['kind'].lower()}{nm} -> "
                    f"{'true' if d['value'] and d['kind'] in ('If','While','For') else d['value']}"
                )
        calls = data["calls"]
        if calls:
            print(f"  call/return ({len(calls)}):")
            for c in calls:
                print(f"    {c['kind']:6} {c['fn']}  {c['other']}  (depth {c['depth']})")
        fns = data["functions"]
        if fns:
            print("  per-function:")
            for name in sorted(fns):
                t = fns[name]
                params = f"  params [{', '.join(t['params'])}]" if t["params"] else ""
                print(f"    {name}: enter {t['enter']} · exit {t['exit']}{params}")

    # -- locals / breakpoints ---------------------------------------------
    def _locals(self):
        locs = self.session.read_locals()
        if not locs:
            print("(no locals)")
            return
        for v in locs:
            arg = " arg" if v.is_argument else ""
            mark = {
                "new": "+ ",
                "changed": "▲ ",
                "same": "  ",
            }.get(v.status, "  ")
            change = f"  ({v.prev_value} →)" if v.status == "changed" else ""
            print(f"{mark}{v.name}{arg}: {v.value.display}  ({v.value.cpy_type}){change}")

    def _backtrace(self):
        frames = self.session.call_stack()
        if not frames:
            print("  (no frames)")
            return
        for i, fr in enumerate(frames):
            mark = "* " if i == 0 else "  "
            print(f"{mark}#{fr.depth} {fr.function}  [nid {fr.nid}]")

    def _tree(self):
        rows = self.session.recursion_tree()
        if not rows:
            print("  (no calls yet)")
            return
        for r in rows:
            indent = "   " * r["depth"]
            branch = "└ " if r["depth"] else ""
            fn = f"{indent}{branch}{r['function']}"
            if r["rec_depth"] > 1:
                fn += f"  (×{r['rec_depth']})"
            mark = "* " if r["current"] else "  "
            print(f"{mark}{fn}  [{r['visits']} visits]")

    def _input(self, text: str):
        if not text:
            print("usage: in TEXT  (feeds a line to a running program)")
            return
        self.session.feed_input(text)
        print(f"queued input: {text}")

    def _print_var(self, name: str):
        for v in self.session.read_locals():
            if v.name == name:
                print(f"{v.name} = {v.value.display}  ({v.value.cpy_type})")
                return
        print(f"{name} is not in the current scope")

    def _break(self, raw: str):
        parts = raw.split()
        if len(parts) < 2:
            print("usage: b [file:]LINE ; b fib.cpy:12")
            return
        spec = parts[1]
        file, line = parse_breakpoint_spec(spec, self._current_file())
        if line <= 0:
            print(f"invalid breakpoint spec: {spec}")
            return
        bp = self.session.add_source_breakpoint(file, line)
        print(bp.location or bp.description)

    def _del_bp(self, raw: str):
        parts = raw.split()
        if len(parts) < 2:
            print("usage: d <breakpoint-id>")
            return
        try:
            bp_id = int(parts[1])
        except ValueError:
            print(f"invalid breakpoint id: {parts[1]}")
            return
        if self.session.remove_breakpoint(bp_id):
            print(f"removed breakpoint {bp_id}")
        else:
            print(f"no breakpoint {bp_id}")

    def _set_bp_enabled(self, spec: str, enabled: bool):
        if not spec:
            print(f"usage: {'on' if enabled else 'off'} <breakpoint-id>")
            return
        try:
            bp_id = int(spec)
        except ValueError:
            print(f"invalid breakpoint id: {spec}")
            return
        bp = self.session.set_breakpoint_enabled(bp_id, enabled)
        if bp is None:
            print(f"no breakpoint {bp_id}")
            return
        print(f"{'enabled' if enabled else 'disabled'} {bp.description}")

    def _heap(self):
        cards = self.session.heap_view()
        if not cards:
            print("(no live objects)")
            return
        for c in cards:
            addr = f"0x{c['address']:x}" if c.get("address") else "-"
            if c.get("slots"):
                print(f"{addr}  box  {c['detail']}  [{', '.join(c['slots'])}]")
            else:
                print(f"{addr}  {c.get('kind', '?'):<8} {c['detail']}")

    def _current_file(self) -> str:
        st = self.session.sidecar.step(self.session.traversal.state.nid)
        return (
            st.get("file")
            if st
            else next(iter(self.session.sidecar.load().get("files", [])), "")
        )

    def _trace(self):
        tr = self.session.traversal
        if not tr.state.stack:
            print("  (no AST stack)")
            return
        for f in tr.state.stack:
            nm = type(f.ast_node).__name__ if f.ast_node is not None else "?"
            if isinstance(f.ast_node, dict):
                nm = "For"
            print(f"  {nm} #{f.nid} fn={f.function or '?'}")


class _Exited(Exception):
    pass


# ---------------------------------------------------------------------------
# orchestration
# ---------------------------------------------------------------------------


def build_and_session(args):
    src = os.path.abspath(args.source)
    if not args.no_build:
        from cpdb.compiler import debug_build

        out = args.out
        if not out:
            base = os.path.splitext(src)[0]
            out = base + "_dbg"
        res = debug_build(
            src,
            output=out,
            opt_level=args.opt,
            no_gc=args.no_gc,
            no_userspace=args.no_userspace,
        )
        binary = res.binary
        sidecar_path = res.metadata_path
        model = res.model
    else:
        base, _ = os.path.splitext(src)
        binary = args.binary or (base + "_dbg")
        if not os.path.exists(binary):
            binary = base
        sidecar_path = os.path.splitext(binary)[0] + ".cpdb.json"

        try:
            parsed, _w, _g = cpyte.parse_and_analyze(
                open(src).read(),
                enable_extensions=not args.no_userspace,
                no_gc=args.no_gc,
                filepath=src,
                workspace_root=os.path.dirname(src) or os.getcwd(),
            )
        except cpyte.CpyteCompileError as e:
            raise SystemExit(f"static analysis failed: {e}")
        model = build_ast_model(parsed, src)

    sidecar = Sidecar(sidecar_path)
    sidecar.load()
    backend = factory()
    session = CPDBSession(backend, sidecar, model=model)
    session.launch(binary, timeout=60.0)
    for line in args.input:
        if not line.endswith("\n"):
            line += "\n"
        session.feed_input(line)
    return session, sidecar


def main(argv=None):
    p = argparse.ArgumentParser(prog="cpy debug", description=__doc__)
    _build_opts(p)
    _run_opts(p)
    args = p.parse_args(argv)

    session, _sidecar = build_and_session(args)
    cli = DebugCLI(session, echo_stops=args.echo_stops)

    print(
        f"-- launched pid={session.backend.process.pid} "
        f"backend={session.backend.name} --"
    )
    print(cli._status())
    _print_outputs(session)
    print()
    print(HELP if not args.commands else "type ? for help")
    try:
        if args.commands:
            for cmd in args.commands.split(";"):
                cmd = cmd.strip()
                if not cmd:
                    continue
                cli.run_cmd(cmd)
            if args.quit_exit:
                return 0
        else:
            _repl(cli)
    except _Exited:
        pass
    finally:
        try:
            session.kill()
        except Exception:
            pass
    return 0


def _repl(cli: DebugCLI):
    while True:
        try:
            raw = input("cpdb> ")
        except (EOFError, KeyboardInterrupt):
            print()
            return
        try:
            cli.run_cmd(raw)
        except _Exited:
            return
        except KeyboardInterrupt:
            print("(interrupted)")
        except NotImplementedError as e:
            print(f"not supported by this backend: {e}")
        except ConnectionError as e:
            print(f"backend error: {e}")


if __name__ == "__main__":
    sys.exit(main())
