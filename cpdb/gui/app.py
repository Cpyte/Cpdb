"""tkinter debugger front-end.

Kept deliberately free of any backend/project imports in module scope so the
module stays importable on headless machines; everything tkinter/tk is created
inside :func:`build` when a display is actually available.

Design: summaries are always on screen (call stack, recursion path, current
variables, breakpoints, output). "Extremely detailed when needed" comes from
double-clicking any row (frame / variable / call-path node) to open a detail
dialog, plus state-aware buttons and keyboard shortcuts.
"""

from __future__ import annotations

import os
import queue
import threading

# -- dark palette (plain data; tkinter itself is imported lazily in build()) --
# Note: tkinter sites that use foreground fragments (treeview tag backgrounds,
# helper-label greys) read from here, so every widget is themed consistently.
THEME = {
    "bg_win": "#1e2430",       # window / panel backdrop
    "panel": "#232a38",        # label frames, frames
    "field": "#181d28",        # text + treeview bodies
    "field_focus": "#1d2636",  # focused entry
    "border": "#2e3748",       # edges, paned sash
    "trough": "#141924",       # scrollbar trough
    "fg": "#d6dbe5",           # main text
    "fg_muted": "#8b95a7",     # helper labels, hints
    "fg_head": "#aab4c8",      # treeview headings, label-frame titles
    "fg_disab": "#5a6272",     # disabled buttons
    "insert": "#a8c7f0",       # text caret
    "sel_bg": "#2b4a6f",       # row/selection highlight
    "cur_row": "#27405e",      # "current frame" row in the trees
    "curline": "#3d4a63",      # current source statement
    "bp_bg": "#5b2d33",        # breakpoint source line
    "new_bg": "#1f3a2a",       # "new" variable cell
    "changed_bg": "#473e1d",   # "changed" variable cell
    "arg_fg": "#9fc3e8",       # argument names
    "btn": "#2c3546",
    "btn_active": "#354055",
    "btn_pressed": "#242c3b",
    "btn_disab": "#252b36",
    "icon_bg": "#14202e",      # app-icon glyph colors
    "icon_fg": "#4fc1ff",
    "icon_dot": "#ff5f56",
}


# -- pure helpers (unit-testable without a display) -------------------------


def parse_breakpoint_spec(spec: str, default_file: str):
    """``12`` -> ('',12) ; ``fib.cpy:12`` -> ('fib.cpy',12).

    A malformed or non-positive line yields ``(file, 0)`` so callers always
    get a line they can reject without exceptions.
    """
    if ":" in spec:
        f, _, line = spec.rpartition(":")
        file = f or default_file
    else:
        f, line, file = default_file, spec, default_file
    try:
        line = int(line)
    except ValueError:
        return (file, 0)
    return (file, line) if line > 0 else (file, 0)


def source_line_at(lines: list[str], line: int, width: int = 4):
    """Return ('header', [(lineno, text, is_current)]) for a source window."""
    lo = max(1, line - width)
    hi = min(len(lines), line + width)
    rows = [(i + 1, lines[i], i + 1 == line) for i in range(lo - 1, hi)]
    return rows


def make_request(fn, *args, **kwargs):
    """Small RPC box: run ``fn(*a, **k)`` in a thread, push onto a queue."""
    q: queue.Queue = queue.Queue(maxsize=1)

    def _run():
        try:
            q.put(("ok", fn(*args, **kwargs)))
        except BaseException as e:  # noqa: BLE001 - surfaced to the GUI
            q.put(("err", e))

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    return q, t


def _built_lines(source_path: str):
    if os.path.exists(source_path):
        with open(source_path) as f:
            return f.read().splitlines()
    return []


def build(source_path, session=None, on_session=None, **kwargs):
    """Create and return a tkinter app for `source_path`.

    `session` may be an already-created CPDBSession (e.g. from the CLI); when
    omitted, one is built from `source_path` via cli.build_and_session().
    """
    from tkinter import (
        BOTH,
        DISABLED,
        END,
        LEFT,
        Menu,
        NORMAL,
        PhotoImage,
        Scrollbar,
        StringVar,
        Text,
        Tk,
        Toplevel,
        X,
        Y,
        ttk,
        Canvas,
    )

    PANEL_ORDER = (
        "Call Stack",
        "Recursion Tree",
        "Variables",
        "Heap",
        "Watches",
        "Insight",
        "Breakpoints",
    )
    PANEL_OPTIONS = {
        "Call Stack": {"fill": X},
        "Recursion Tree": {"fill": BOTH, "expand": True},
        "Variables": {"fill": X},
        "Heap": {"fill": X},
        "Watches": {"fill": X},
        "Insight": {"fill": X},
        "Breakpoints": {"fill": X},
    }

    class DebugApp:
        def __init__(self, session=None):
            self.root = Tk()
            self.root.title("CPDB – CPyte Debugger")
            self.root.geometry("1320x860")
            self.session = session
            self._busy = False
            self._exited = False
            self._running = False
            self._frame_locals_index = 0
            self._src_click_job = None
            self._src_lo = None
            self.watch_list: list[str] = []
            self._build_widgets()
            self._apply_theme()
            self._apply_icon()
            self._bind_keys()
            self._arrange()
            self._sync_buttons()
            self.root.after(50, self._poll)
            if self.session is not None:
                self._refresh()
            self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        # -- ui ---------------------------------------------------------
        def _build_widgets(self):
            self._view_vars = {}
            self._panel_frames = {}
            self._build_menubar()

            bar = ttk.Frame(self.root)
            bar.pack(side="top", fill=X)
            self._run_buttons = {}
            for label, cmd in (
                ("Rerun   ⌘R", self.cmd_rerun),
                ("Continue   F5", self.cmd_continue),
                ("Pause", self.cmd_pause),
                ("Step Over   F10", self.cmd_over),
                ("Step Into   F11", self.cmd_into),
                ("Step Out   ⇧F11", self.cmd_out),
                ("Stop   ⇧F5", self.cmd_stop),
            ):
                btn = ttk.Button(bar, text=label, command=cmd)
                btn.pack(side=LEFT, padx=2, pady=3)
                self._run_buttons[label.split(None, 1)[0]] = btn

            self.body = ttk.PanedWindow(self.root, orient="horizontal")
            self.body.pack(fill=BOTH, expand=True)

            # -- source pane -------------------------------------------
            self.src_pane = ttk.LabelFrame(self.body, text="Source")
            self.src = Text(
                self.src_pane, wrap="none", font=("Menlo", 12), state=DISABLED
            )
            sb = Scrollbar(self.src_pane, command=self.src.yview)
            self.src.config(yscrollcommand=sb.set)
            sb.pack(side="right", fill=Y)
            self.src.pack(side="left", fill=BOTH, expand=True)
            self.src.tag_configure("cur", background="#fdf6d8")
            self.src.tag_configure("bp", background="#ffd7d7")
            self.src.tag_configure("off", background="#eeeeee", foreground="#888888")
            self.src.bind("<Button-1>", self._on_src_click, add="+")
            self.src.bind("<Double-1>", self._on_src_double, add="+")

            # -- right panels (view toggles in the View menu) ----------
            panels_outer = ttk.Frame(self.body)
            self._panels_sb = Scrollbar(panels_outer, orient="vertical")
            self._panels_canvas = Canvas(
                panels_outer, highlightthickness=0, bd=0,
                yscrollcommand=self._panels_sb.set,
            )
            self._panels_sb.config(command=self._panels_canvas.yview)
            self._panels_sb.pack(side="right", fill=Y)
            self._panels_canvas.pack(side="left", fill=BOTH, expand=True)
            self.panels = ttk.Frame(self._panels_canvas)
            self._panels_win = self._panels_canvas.create_window(
                (0, 0), window=self.panels, anchor="nw"
            )
            self.panels.bind(
                "<Configure>",
                lambda _e: self._panels_canvas.config(
                    scrollregion=self._panels_canvas.bbox("all")
                ),
            )
            self._panels_canvas.bind(
                "<Configure>",
                lambda e: self._panels_canvas.itemconfig(
                    self._panels_win, width=e.width
                ),
            )

            call = ttk.LabelFrame(self.panels, text="Call Stack")
            ttk.Label(call, text="double-click for frame details", foreground=THEME["fg_muted"]).pack(
                anchor="w", padx=4, pady=(0, 2)
            )
            self.callstack_tv = ttk.Treeview(
                call, columns=("d", "fn", "nid", "loc"), show="headings", height=5
            )
            for c, t, w in (
                ("d", "#", 34),
                ("fn", "function", 110),
                ("nid", "node", 46),
                ("loc", "location", 120),
            ):
                self.callstack_tv.heading(c, text=t)
                self.callstack_tv.column(c, width=w, stretch=c == "fn")
            self.callstack_tv.tag_configure("cur", background="#d6e9f8")
            self.callstack_tv.pack(fill=X, padx=4, pady=(0, 2))
            self.callstack_tv.bind("<Double-1>", self._show_stack_detail)
            self.callstack_tv.bind("<Button-1>", self._on_call_select, add="+")
            self._panel_frames["Call Stack"] = call

            rec = ttk.LabelFrame(self.panels, text="Recursion Tree")
            ttk.Label(rec, text="current call path · ×N = repeated frames below", foreground=THEME["fg_muted"]).pack(
                anchor="w", padx=4, pady=(0, 2)
            )
            self.rec_tv = ttk.Treeview(
                rec, columns=("fn", "depth", "visits"), show="headings", height=8
            )
            for c, t, w in (
                ("fn", "call path", 320),
                ("depth", "path depth", 72),
                ("visits", "visits", 60),
            ):
                self.rec_tv.heading(c, text=t)
                self.rec_tv.column(c, width=w, stretch=c == "fn")
            self.rec_tv.tag_configure("cur", background="#d6e9f8")
            self.rec_tv.pack(fill=BOTH, expand=True, padx=4, pady=(0, 2))
            self.rec_tv.bind("<Double-1>", self._show_rec_detail)
            self._panel_frames["Recursion Tree"] = rec

            vp = ttk.LabelFrame(self.panels, text="Variables")
            self._vars_header = StringVar(value="")
            ttk.Label(vp, textvariable=self._vars_header, foreground=THEME["fg_muted"]).pack(
                anchor="w", padx=4, pady=(0, 2)
            )
            self.vars = ttk.Treeview(
                vp,
                columns=("name", "type", "value", "change"),
                show="headings",
                height=12,
            )
            for c, t in (("name", "name"), ("type", "type"), ("value", "value"), ("change", "from")):
                self.vars.heading(c, text=t)
                self.vars.column(c, width=90)
            self.vars.column("value", width=110)
            self.vars.column("change", width=110)
            self.vars.tag_configure("arg", font=("Helvetica", 10, "italic"))
            self.vars.tag_configure("new", background="#e4f3e4")
            self.vars.tag_configure("changed", background="#fff0c2")
            self.vars.pack(fill=X, padx=4, pady=(0, 2))
            self.vars.bind("<Double-1>", self._show_var_detail)
            self._panel_frames["Variables"] = vp

            hp = ttk.LabelFrame(self.panels, text="Heap · objects")
            ttk.Label(
                hp,
                text="debug boxes + value cells + string objects",
                foreground=THEME["fg_muted"],
            ).pack(anchor="w", padx=4, pady=(0, 2))
            self.heap_tv = ttk.Treeview(
                hp,
                columns=("addr", "kind", "detail"),
                show="headings",
                height=6,
            )
            for c, t, w in (
                ("addr", "address", 92),
                ("kind", "kind", 60),
                ("detail", "card", 280),
            ):
                self.heap_tv.heading(c, text=t)
                self.heap_tv.column(c, width=w, stretch=c == "detail")
            self.heap_tv.pack(fill=X, padx=4, pady=(0, 2))
            self._panel_frames["Heap"] = hp

            wch = ttk.LabelFrame(self.panels, text="Watch Expressions")
            ttk.Label(
                wch, text="re-evaluated every stop against the current frame",
                foreground=THEME["fg_muted"],
            ).pack(anchor="w", padx=4, pady=(0, 2))
            wr = ttk.Frame(wch)
            self.watch_var = StringVar()
            self.watch_entry = ttk.Entry(wr, textvariable=self.watch_var, width=20)
            self.watch_entry.pack(side=LEFT)
            ttk.Button(wr, text="Watch", command=self.cmd_add_watch).pack(side=LEFT)
            ttk.Button(wr, text="Del", command=self.cmd_del_watch).pack(side=LEFT, padx=(4, 0))
            wr.pack(anchor="w", padx=4, pady=(0, 2))
            self.watch_entry.bind("<Return>", lambda _e: self.cmd_add_watch())
            self.watch_tv = ttk.Treeview(
                wch, columns=("expr", "value", "type"), show="headings", height=6
            )
            for c, t, w in (
                ("expr", "expression", 110),
                ("value", "value", 150),
                ("type", "type", 60),
            ):
                self.watch_tv.heading(c, text=t)
                self.watch_tv.column(c, width=w)
            self.watch_tv.pack(fill=X, padx=4, pady=(0, 2))
            self.watch_tv.bind("<Delete>", lambda _e: self.cmd_del_watch())
            self._panel_frames["Watches"] = wch

            ins = ttk.LabelFrame(self.panels, text="Insight")
            ttk.Label(
                ins, text="reuse history · decisions · call systematics",
                foreground=THEME["fg_muted"],
            ).pack(anchor="w", padx=4, pady=(0, 2))
            self.insight_tv = ttk.Treeview(
                ins, columns=("what", "value", "at"), show="tree headings", height=14
            )
            self.insight_tv.column("what", width=170, stretch=True)
            self.insight_tv.column("value", width=120)
            self.insight_tv.column("at", width=150)
            self.insight_tv.heading("what", text="what")
            self.insight_tv.heading("value", text="value")
            self.insight_tv.heading("at", text="at")
            self.insight_tv.tag_configure("sec", font=("Helvetica", 10, "bold"))
            self.insight_tv.pack(fill=X, padx=4, pady=(0, 2))
            self._panel_frames["Insight"] = ins

            bpf = ttk.LabelFrame(self.panels, text="Breakpoints")
            ttk.Label(bpf, text="click/F9 cycles on → off → on · Del removes", foreground=THEME["fg_muted"]).pack(
                anchor="w", padx=4, pady=(0, 2)
            )
            bp_row = ttk.Frame(bpf)
            self.bp_var = StringVar()
            self.bp_entry = ttk.Entry(bp_row, textvariable=self.bp_var, width=18)
            self.bp_entry.pack(side=LEFT)
            ttk.Button(bp_row, text="Add", command=self.cmd_add_bp).pack(side=LEFT)
            ttk.Button(bp_row, text="Del", command=self.cmd_del_bp).pack(side=LEFT, padx=(4, 0))
            bp_row.pack(anchor="w", padx=4, pady=(0, 2))
            self.bp_entry.bind("<Return>", lambda _e: self.cmd_add_bp())
            self.bps = ttk.Treeview(
                bpf, columns=("id", "state", "loc"), show="headings", height=5
            )
            self.bps.heading("id", text="id")
            self.bps.heading("state", text="state")
            self.bps.heading("loc", text="location")
            self.bps.column("id", width=36)
            self.bps.column("state", width=52)
            self.bps.column("loc", width=180)
            self.bps.tag_configure("off", foreground=THEME["fg_muted"])
            self.bps.bind("<Delete>", lambda _e: self.cmd_del_bp())
            self.bps.bind("<Double-1>", lambda _e: self.cmd_toggle_bp())
            self.bps.pack(fill=X, padx=4)
            self._panel_frames["Breakpoints"] = bpf

            self.body.add(self.src_pane, weight=4)
            self.body.add(panels_outer, weight=3)
            self._src_in_body = True

            # -- output + program input ----------------------------------
            self.outf = ttk.LabelFrame(self.root, text="Output · Program input")
            inp = ttk.Frame(self.outf)
            self.inp_status = StringVar(value="")
            ttk.Label(inp, textvariable=self.inp_status, width=16, anchor="w").pack(
                side=LEFT, padx=(6, 2)
            )
            self.inp_var = StringVar()
            self.inp_entry = ttk.Entry(inp, textvariable=self.inp_var)
            self.inp_entry.pack(side=LEFT, fill=X, expand=True, padx=4, pady=2)
            self.inp_entry.bind("<Return>", self._send_input)
            ttk.Button(inp, text="Send to program", command=self._send_input).pack(
                side=LEFT, padx=(2, 6)
            )
            inp.pack(side="top", fill=X)
            self.console = Text(
                self.outf, height=7, font=("Menlo", 11), state=DISABLED
            )
            self.console.pack(side="left", fill=BOTH, expand=True)
            csb = Scrollbar(self.outf, command=self.console.yview)
            self.console.config(yscrollcommand=csb.set)
            csb.pack(side="right", fill=Y)
            self.outf.pack(side="bottom", fill=X)

            self.status = ttk.Label(self.root, text="", anchor="w")
            self.status.pack(side="bottom", fill=X)
            self.status.config(
                text=("F5 continue · F10 over · F11 into · ⇧F11 out · "
                      "⇧F5 stop · ⌘R rerun · F9 breakpoint · "
                      "click line = bp · double-click = run-to · ⌘/ help")
            )

        def _build_menubar(self):
            menubar = Menu(self.root)
            run = Menu(menubar, tearoff=0)
            run.add_command(label="Rerun", command=self.cmd_rerun, accelerator="⌘R")
            run.add_separator()
            run.add_command(label="Continue", command=self.cmd_continue, accelerator="F5")
            run.add_command(label="Pause", command=self.cmd_pause)
            run.add_command(label="Step Over", command=self.cmd_over, accelerator="F10")
            run.add_command(label="Step Into", command=self.cmd_into, accelerator="F11")
            run.add_command(label="Step Out", command=self.cmd_out, accelerator="⇧F11")
            run.add_separator()
            run.add_command(label="Stop", command=self.cmd_stop, accelerator="⇧F5")
            menubar.add_cascade(label="Run", menu=run)

            view = Menu(menubar, tearoff=0)
            self._view_vars["Source"] = _boolvar()
            for name in PANEL_ORDER:
                self._view_vars[name] = _boolvar()
            view.add_checkbutton(
                label="Source", variable=self._view_vars["Source"], command=self._arrange
            )
            for name in PANEL_ORDER:
                view.add_checkbutton(
                    label=name, variable=self._view_vars[name], command=self._arrange
                )
            menubar.add_cascade(label="View", menu=view)

            helpm = Menu(menubar, tearoff=0)
            helpm.add_command(label="Keyboard shortcuts", command=self._show_help)
            menubar.add_cascade(label="Help", menu=helpm)
            self.root.config(menu=menubar)

        def _apply_theme(self):
            """Dark palette across frames, trees, entries, texts and tags."""
            self.root.configure(bg=THEME["bg_win"])
            style = ttk.Style(self.root)
            try:
                style.theme_use("clam")
            except Exception:
                pass  # fall back to the platform theme's defaults
            style.configure(
                ".",
                background=THEME["panel"],
                foreground=THEME["fg"],
                fieldbackground=THEME["field"],
                bordercolor=THEME["border"],
                lightcolor=THEME["panel"],
                darkcolor=THEME["panel"],
                troughcolor=THEME["trough"],
                arrowcolor=THEME["fg_muted"],
                selectbackground=THEME["sel_bg"],
                selectforeground=THEME["fg"],
            )
            style.configure("TFrame", background=THEME["panel"])
            style.configure(
                "TLabelframe",
                background=THEME["panel"],
                bordercolor=THEME["border"],
            )
            style.configure(
                "TLabelframe.Label",
                background=THEME["panel"],
                foreground=THEME["fg_head"],
            )
            style.configure(
                "TButton",
                background=THEME["btn"],
                foreground=THEME["fg"],
                bordercolor=THEME["border"],
                padding=(8, 3),
            )
            style.map(
                "TButton",
                background=[
                    ("disabled", THEME["btn_disab"]),
                    ("active", THEME["btn_active"]),
                    ("pressed", THEME["btn_pressed"]),
                ],
                foreground=[("disabled", THEME["fg_disab"])],
            )
            style.configure(
                "TEntry",
                fieldbackground=THEME["field"],
                foreground=THEME["fg"],
                insertcolor=THEME["insert"],
                bordercolor=THEME["border"],
                lightcolor=THEME["border"],
                darkcolor=THEME["border"],
                padding=2,
            )
            style.map("TEntry", fieldbackground=[("focus", THEME["field_focus"])])
            style.configure(
                "Treeview",
                background=THEME["field"],
                fieldbackground=THEME["field"],
                foreground=THEME["fg"],
                bordercolor=THEME["border"],
                relief="flat",
            )
            style.configure(
                "Treeview.Heading",
                background=THEME["btn"],
                foreground=THEME["fg_head"],
                relief="flat",
                padding=(6, 4),
            )
            style.map(
                "Treeview",
                background=[("selected", THEME["sel_bg"])],
                foreground=[("selected", THEME["fg"])],
            )
            style.configure("TPanedwindow", background=THEME["border"])
            for sb_name in ("Vertical.TScrollbar", "Horizontal.TScrollbar"):
                style.configure(
                    sb_name,
                    background=THEME["btn"],
                    troughcolor=THEME["trough"],
                    bordercolor=THEME["border"],
                    arrowcolor=THEME["fg_muted"],
                    relief="flat",
                )
            for w in (self.src, self.console):
                w.configure(
                    bg=THEME["field"],
                    fg=THEME["fg"],
                    insertbackground=THEME["insert"],
                    selectbackground=THEME["sel_bg"],
                    selectforeground=THEME["fg"],
                    relief="flat",
                    highlightthickness=0,
                )
            self.src.tag_configure("cur", background=THEME["curline"])
            self.src.tag_configure("bp", background=THEME["bp_bg"])
            self.callstack_tv.tag_configure("cur", background=THEME["cur_row"])
            self.rec_tv.tag_configure("cur", background=THEME["cur_row"])
            self.vars.tag_configure(
                "arg", font=("Helvetica", 10, "italic"), foreground=THEME["arg_fg"]
            )
            self.vars.tag_configure("new", background=THEME["new_bg"])
            self.vars.tag_configure("changed", background=THEME["changed_bg"])
            self.vars.tag_configure("hint", foreground=THEME["fg_muted"])
            for tv in (self.callstack_tv, self.rec_tv):
                tv.tag_configure("hint", foreground=THEME["fg_muted"])

        def _apply_icon(self):
            """Draw a small 'debug play' glyph and attach it as the app icon.

            Generated as pixel art (no asset files) so it stays self-contained:
            a cyan play triangle over a navy tile plus a red breakpoint dot.
            """
            img = PhotoImage(width=32, height=32)
            img.put(THEME["icon_bg"], to=(0, 0, 32, 32))
            a, b, c = (7, 7), (7, 24), (24, 15)

            def _inside(px, py):
                d1 = (b[0] - a[0]) * (py - a[1]) - (b[1] - a[1]) * (px - a[0])
                d2 = (c[0] - b[0]) * (py - b[1]) - (c[1] - b[1]) * (px - b[0])
                d3 = (a[0] - c[0]) * (py - c[1]) - (a[1] - c[1]) * (px - c[0])
                neg = d1 < 0 or d2 < 0 or d3 < 0
                pos = d1 > 0 or d2 > 0 or d3 > 0
                return not (neg and pos)

            for y in range(32):
                xs = [x for x in range(32) if _inside(x, y)]
                if xs:
                    img.put(THEME["icon_fg"], to=(xs[0], y, xs[-1] + 1, y + 1))
            for y in range(32):
                for x in range(32):
                    if (x - 24) ** 2 + (y - 24) ** 2 <= 16:
                        img.put(THEME["icon_dot"], to=(x, y, x + 1, y + 1))
            self._icon_img = img  # keep a reference, else tk drops the photo
            try:
                self.root.iconphoto(True, img)
            except Exception:
                pass  # some window managers ignore icons entirely

        def _bind_keys(self):
            for seq, cmd in (
                ("<F5>", self.cmd_continue),
                ("<F10>", self.cmd_over),
                ("<F11>", self.cmd_into),
                ("<Shift-F11>", self.cmd_out),
                ("<Shift-F5>", self.cmd_stop),
                ("<Command-r>", self.cmd_rerun),
                ("<Control-r>", self.cmd_rerun),
                ("<F9>", self._toggle_bp_at_line),
                ("<Command-/>", self._show_help),
                ("<Control-/>", self._show_help),
            ):
                self.root.bind_all(seq, lambda _e, c=cmd: c())
            self._bind_panels_wheel(self.panels)

        def _bind_panels_wheel(self, w):
            def _on_wheel(e):
                self._panels_canvas.yview_scroll(int(-e.delta / 120), "units")
            w.bind("<MouseWheel>", _on_wheel, add="+")
            for c in w.winfo_children():
                self._bind_panels_wheel(c)

        def _arrange(self):
            for fr in self._panel_frames.values():
                fr.pack_forget()
            if self._view_vars["Source"].get() and not self._src_in_body:
                self._src_in_body = True
                self.body.add(self.src_pane, weight=4)
            elif not self._view_vars["Source"].get() and self._src_in_body:
                self.body.forget(self.src_pane)
                self._src_in_body = False
            for name in PANEL_ORDER:
                if not self._view_vars[name].get():
                    continue
                opts = PANEL_OPTIONS[name]
                self._panel_frames[name].pack(
                    side="top", fill=opts["fill"], expand=bool(opts.get("expand"))
                )

        # -- state --------------------------------------------------------
        def _set_busy(self, busy: bool):
            self._busy = busy
            self._sync_buttons()

        def _sync_buttons(self):
            for name, btn in self._run_buttons.items():
                if name == "Pause":
                    on = (
                        self.session is not None
                        and self._running
                        and not self._exited
                    )
                elif name == "Stop":
                    on = self.session is not None and not self._exited
                else:
                    on = (
                        self.session is not None
                        and not self._busy
                        and not self._running
                        and not self._exited
                    )
                btn.config(state=NORMAL if on else DISABLED)

        # -- rpc helpers -------------------------------------------------
        def _submit(self, fn, ok=None, force=False, *args, **kwargs):
            if self.session is None:
                return
            if self._busy and not force:
                return
            self._set_busy(True)
            q, _t = make_request(fn, *args, **kwargs)

            def _collect():
                try:
                    kind, res = q.get_nowait()
                except queue.Empty:
                    self.root.after(30, _collect)
                    return
                self._set_busy(False)
                if kind == "err":
                    self._console(f"[debugger] error: {res}\n")
                    return
                if ok is not None:
                    ok(res)

            self.root.after(10, _collect)

        # -- commands ----------------------------------------------------
        def cmd_rerun(self):
            if self.session is None:
                return
            self._submit(self.session.restart, ok=self._after_rerun)

        def _after_rerun(self, ev):
            self._exited = False
            self._running = False
            self._clear_panes()
            self.bp_var.set("")
            self.inp_var.set("")
            self.inp_status.set("")
            self.status.config(text="")
            self._after_cmd(ev)

        def cmd_continue(self):
            if self._exited:
                return
            self._running = True
            self._sync_buttons()
            self.status.config(text="running…")
            self._submit(self.session.resume, ok=self._after_cmd, hint=True)

        def cmd_pause(self):
            """Pause the running inferior. Delivers SIGSTOP without touching
            the in-flight read loop; the resume worker then folds the stop
            into the normal refresh, so this only waits for it to land."""
            if self.session is None or self._exited or not self._running:
                return
            self.status.config(text="pausing…")
            q, _t = make_request(self.session.pause)

            def _collect():
                try:
                    q.get_nowait()
                except queue.Empty:
                    self.root.after(30, _collect)
                    return
                if self._running:
                    self.status.config(text="" if self._busy else "paused")

            self.root.after(10, _collect)

        def cmd_over(self):
            self._step("step_over", "step over…")

        def cmd_into(self):
            self._step("step_into", "step into…")

        def cmd_out(self):
            self._step("step_out", "step out…")

        def _step(self, name, label):
            if self._exited:
                return
            self._running = True
            self._sync_buttons()
            self.status.config(text=label)
            self._submit(getattr(self.session, name), ok=self._after_cmd)

        def cmd_stop(self):
            if self._exited:
                return
            self._running = True
            if self._busy:
                self.status.config(text="stopping…")
            self._sync_buttons()
            self._submit(self.session.kill, ok=self._after_stop, force=True)

        def _after_stop(self, _res):
            self._running = False
            self._exited = True
            self.status.config(text="-- program stopped --")
            self.inp_status.set("(stopped)")
            self._clear_panes()
            self._refresh_bps()
            self._drain_output()
            self._console("[debugger] program stopped\n")
            self._sync_buttons()

        def _send_input(self, _ev=None):
            text = self.inp_var.get()
            if not text or self.session is None:
                return
            self.inp_var.set("")
            if not self._running:
                self.inp_status.set("(program paused)")
                self._console("[debugger] program is not running — start it first\n")
                return
            self.session.feed_input(text)
            self.inp_status.set(f"sent: {text}")
            self._console(f"» {text}\n")

        def _after_cmd(self, ev):
            kind = getattr(ev, "kind", None)
            if kind in ("process.stopped", "signal"):
                self._running = False
                self._refresh()
                return
            if kind == "process.exited":
                self._running = False
                self._exited = True
                code = getattr(ev, "exit_code", None)
                self.status.config(text=f"-- program exited with code {code} --")
                self.inp_status.set("(exited)")
                self._clear_panes()
                self._refresh_bps()
                self._drain_output()
                self._sync_buttons()
                return
            self._refresh()

        def _clear_panes(self):
            self.src.config(state=NORMAL)
            self.src.delete("1.0", END)
            self.src.config(state=DISABLED)
            self.console.config(state=NORMAL)
            self.console.delete("1.0", END)
            self.console.config(state=DISABLED)
            for tv in (
                self.vars,
                self.heap_tv,
                self.callstack_tv,
                self.rec_tv,
                self.insight_tv,
            ):
                for it in tv.get_children():
                    tv.delete(it)

        def cmd_add_bp(self):
            if self.session is None or self._exited:
                return
            spec = self.bp_var.get().strip()
            if not spec:
                self._toggle_bp_at_line()
                return
            file, line = parse_breakpoint_spec(spec, self._current_file())
            if line <= 0:
                self._console(f"[breakpoint] invalid spec: {spec!r}\n")
                return
            bp = self.session.add_source_breakpoint(file, line)
            self._console(f"[breakpoint] {bp.location or bp.description}\n")
            self._refresh_bps()
            self._refresh_loc()

        def _current_file(self) -> str:
            nid = self.session.traversal.state.nid
            st = self.session.sidecar.step(nid)
            return (
                st.get("file")
                if st
                else self.session.sidecar.load().get("main_file", "")
            )

        def _toggle_bp_at_line(self, _ev=None):
            if self.session is None or self._exited:
                return
            st = self.session.sidecar.step(self.session.traversal.state.nid)
            if not st:
                return
            self._do_toggle_bp(st.get("file"), st.get("line"))

        def _do_toggle_bp(self, file, line):
            if not self.session.has_line(file, line):
                base = os.path.basename(file)
                self._console(f"[breakpoint] no debugger tracer at {base}:{line}\n")
                return
            for bp_id, bp in list(self.session.bps.items()):
                if bp_id > 0 and bp.file == file and bp.line == line:
                    # cycle enabled <-> disabled (delete is Del / panel button)
                    self.session.set_breakpoint_enabled(bp_id, not bp.enabled)
                    state = "enabled" if bp.enabled else "disabled"
                    self._console(f"[breakpoint] {state} {bp.location or bp.description}\n")
                    self._refresh_bps()
                    self._refresh_loc()
                    return
            bp = self.session.add_source_breakpoint(file, line)
            self._console(f"[breakpoint] {bp.location or bp.description}\n")
            self._refresh_bps()
            self._refresh_loc()

        def cmd_toggle_bp(self):
            iid = (self.bps.selection() or [None])[0]
            if not iid:
                return
            bp_id = self.bps.item(iid, "values")[0]
            try:
                bp_id = int(bp_id)
            except (TypeError, ValueError):
                return
            bp = self.session.bps.get(bp_id)
            if bp is None:
                return
            self.session.set_breakpoint_enabled(bp_id, not bp.enabled)
            self._refresh_bps()
            self._refresh_loc()

        def cmd_del_bp(self):
            iid = (self.bps.selection() or [None])[0]
            if not iid or self.session is None:
                return
            try:
                bp_id = int(self.bps.item(iid, "values")[0])
            except (TypeError, ValueError):
                return
            self.session.remove_breakpoint(bp_id)
            self._refresh_bps()
            self._refresh_loc()

        # -- source pane clicks --------------------------------------------
        def _click_line(self, ev):
            try:
                txt = str(self.src.index(f"@{ev.x},{ev.y}"))
                return int(txt.split(".", 1)[0])
            except Exception:
                return None

        def _src_line_at(self, text_line):
            if self._src_lo is None:
                return None
            return self._src_lo + text_line - 1

        def _on_src_click(self, ev):
            if self.session is None or self._exited or self._busy:
                return
            line = self._click_line(ev)
            if line is None:
                return
            if self._src_click_job is not None:
                self.root.after_cancel(self._src_click_job)
                self._src_click_job = None
            src_line = self._src_line_at(line)
            if src_line is None:
                return
            self._src_click_job = self.root.after(
                220, lambda s=src_line: self._do_src_toggle(s)
            )

        def _do_src_toggle(self, src_line):
            self._src_click_job = None
            if self.session is None or self._exited or self._busy:
                return
            self._do_toggle_bp(self._current_file(), src_line)

        def _on_src_double(self, ev):
            if self._src_click_job is not None:
                self.root.after_cancel(self._src_click_job)
                self._src_click_job = None
            self._run_to_click_line(ev)

        def _run_to_click_line(self, ev):
            if self.session is None or self._exited or self._busy:
                return
            line = self._click_line(ev)
            if line is None:
                return
            src_line = self._src_line_at(line)
            if src_line is None:
                return
            file = self._current_file()
            if not self.session.has_line(file, src_line):
                self._console(
                    f"[run-to] no debugger tracer at {os.path.basename(file)}:{src_line}\n"
                )
                return
            self._running = True
            self._sync_buttons()
            self.status.config(text=f"run to {os.path.basename(file)}:{src_line} …")
            self._submit(
                self.session.continue_to_line,
                ok=self._after_cmd,
                file=file,
                line=src_line,
            )

        # -- refresh ------------------------------------------------------
        def _poll(self):
            self._drain_output()
            self.root.after(50, self._poll)

        def _drain_output(self):
            backend = self.session.backend if self.session else None
            if backend is None:
                return
            # poll() is the single source of backend output events; using
            # drain_output() too would duplicate program output.
            for ev in backend.poll(0.0):
                text = getattr(ev, "text", None)
                if text and getattr(ev, "stream", "") != "exit":
                    self._console(text)

        def _refresh(self):
            if self.session is None:
                return
            self._refresh_loc()
            self._refresh_stack()
            self._refresh_rec()
            self._refresh_vars()
            self._refresh_heap()
            self._refresh_watch()
            self._refresh_insight()
            self._refresh_bps()
            self._drain_output()

        def _refresh_stack(self):
            self._frames_map = {}
            self._frames_idx = {}
            rows = self.session.call_stack()
            for it in self.callstack_tv.get_children():
                self.callstack_tv.delete(it)
            if not rows:
                self._frame_locals_index = 0
                self._insert_hint(
                    self.callstack_tv,
                    ("", "(no frames)", "", "run the program"),
                )
                return
            if self._frame_locals_index >= len(rows):
                self._frame_locals_index = 0
            for i, fr in enumerate(rows):
                st = self.session.sidecar.step(fr.nid)
                loc = ""
                if st:
                    loc = f"{os.path.basename(st.get('file', ''))}:{st.get('line', '')}"
                tag = ("cur",) if i == 0 else ()
                iid = self.callstack_tv.insert(
                    "", "end", values=(f"#{fr.depth}", fr.function, fr.nid, loc),
                    tags=tag,
                )
                self._frames_map[iid] = fr
                self._frames_idx[iid] = i

        def _refresh_rec(self):
            self._rec_map = {}
            rows = self.session.recursion_tree()
            for it in self.rec_tv.get_children():
                self.rec_tv.delete(it)
            if not rows:
                self._insert_hint(self.rec_tv, ("(no call path yet)", "", ""))
                return
            for r in rows:
                indent = "   " * r["depth"]
                branch = "└ " if r["depth"] else ""
                fn = f"{indent}{branch}{r['function']}"
                if r["rec_depth"] > 1:
                    fn += f"  (×{r['rec_depth']})"
                tag = ("cur",) if r["current"] else ()
                iid = self.rec_tv.insert(
                    "", "end", values=(fn, r["depth"], r["visits"]), tags=tag,
                )
                self._rec_map[iid] = r

        def _on_call_select(self, ev):
            if self.session is None or self._exited:
                return
            iid = ev.widget.identify_row(ev.y)
            self._frame_locals_index = self._frames_idx.get(iid, 0)
            self._refresh_vars()

        def _refresh_vars(self):
            if self._exited:
                return
            self._vars_map = {}
            for it in self.vars.get_children():
                self.vars.delete(it)
            res = self.session.read_frame_locals(self._frame_locals_index)
            locs = res.get("vars") or []
            if not locs:
                self._vars_header.set(res.get("fn") or "(no locals in scope)")
                self._insert_hint(
                    self.vars, ("—", "", "(no locals in scope)", "")
                )
                return
            header = res.get("fn") or "?"
            if res.get("index", 0) != 0:
                header = f"frame #{res['index']} · {header}"
            if res.get("note"):
                header += f"  — {res['note']}"
            self._vars_header.set(header)
            for v in locs:
                tags = []
                if v.is_argument:
                    tags.append("arg")
                if v.status == "new":
                    tags.append("new")
                elif v.status == "changed":
                    tags.append("changed")
                change = (
                    f"{v.prev_value} → {v.value.display}"
                    if v.status == "changed"
                    else ""
                )
                arrow = "▲ " if v.status == "changed" else "+ " if v.status == "new" else ""
                iid = self.vars.insert(
                    "",
                    "end",
                    values=(arrow + v.name, v.value.cpy_type, v.value.display, change),
                    tags=tuple(tags),
                )
                self._vars_map[iid] = v

        def _refresh_heap(self):
            if self._exited:
                return
            tv = self.heap_tv
            for it in tv.get_children():
                tv.delete(it)
            try:
                cards = self.session.heap_view()
            except Exception:
                cards = []
            if not cards:
                self._insert_hint(tv, ("—", "", "(no live objects)"))
                return
            for c in cards:
                addr = f"0x{c['address']:x}" if c.get("address") else "-"
                pad = "  " if c.get("slots") else ""
                tv.insert(
                    "",
                    "end",
                    values=(addr, pad + str(c.get("kind", "")), c.get("detail", "")),
                )

        def _refresh_insight(self):
            """Extremely detailed trail: per-name reuse history, the decision
            log (every valued step), and the call/return systematics."""
            if self._exited:
                return
            data = self.session.insight()
            tv = self.insight_tv
            for it in tv.get_children():
                tv.delete(it)
            fn = data.get("function") or "?"
            total = 0

            hist = data.get("history") or {}
            sec = tv.insert("", "end", tags=("sec",), values=(f"history · {fn}", "", ""))
            if hist:
                for name in sorted(hist):
                    for i, b in enumerate(hist[name]):
                        at = self._loc(b["nid"])
                        what = f"{name} #{i}  (reused)" if i > 0 else f"{name} #{i}"
                        tv.insert(sec, "end", values=(what, f":= {b['value']}", at))
                        total += 1
            else:
                tv.insert(sec, "end", values=("", "(no assignments yet)", ""))

            dec = data.get("decisions") or []
            sec = tv.insert(
                "", "end", tags=("sec",), values=(f"decisions ({len(dec)})", "", "")
            )
            for d in dec[-120:]:
                kw = f" {d['name']}" if d.get("name") else ""
                val = d["value"]
                if d["kind"] in ("If", "While", "For"):
                    val = "true" if val else "false"
                tv.insert(
                    sec,
                    "end",
                    values=(f"{d['kind'].lower()}{kw}", str(val), self._loc(d["nid"])),
                )
                total += 1

            calls = data.get("calls") or []
            sec = tv.insert(
                "", "end", tags=("sec",), values=(f"call/return ({len(calls)})", "", "")
            )
            for c in calls[-80:]:
                tv.insert(
                    sec, "end", values=(f"{c['kind']} {c['fn']}", c["other"], f"depth {c['depth']}")
                )
                total += 1

            fns = data.get("functions") or {}
            sec = tv.insert("", "end", tags=("sec",), values=("per-function", "", ""))
            for name in sorted(fns):
                t = fns[name]
                params = f"params[{', '.join(t['params'])}]" if t["params"] else ""
                tv.insert(
                    sec,
                    "end",
                    values=(name, f"enter {t['enter']} · exit {t['exit']}", params),
                )
                total += 1

            self.insight_tv.tag_configure("sec", font=("Menlo", 10, "bold"))
            if total > 280:
                tv.insert(
                    "",
                    "end",
                    values=("…", f"showing most recent of {total} entries", ""),
                )

        def _insert_hint(self, tv, values):
            tv.tag_configure(
                "hint", foreground=THEME["fg_muted"], font=("Helvetica", 10, "italic")
            )
            tv.insert("", "end", values=values, tags=("hint",))

        # -- watches --------------------------------------------------------
        def cmd_add_watch(self):
            e = self.watch_var.get().strip()
            if not e or self.session is None:
                return
            if e in self.watch_list:
                self.watch_list.remove(e)
            self.watch_list.append(e)
            self.watch_var.set("")
            self._refresh_watch()

        def cmd_del_watch(self):
            for iid in self.watch_tv.selection():
                vals = self.watch_tv.item(iid, "values")
                if vals and vals[0] in self.watch_list:
                    self.watch_list.remove(vals[0])
            if self.watch_list and not self.watch_tv.selection():
                self.watch_list.pop()
            self._refresh_watch()

        def _refresh_watch(self):
            for it in self.watch_tv.get_children():
                self.watch_tv.delete(it)
            if not self.watch_list or self.session is None or self._exited:
                self._insert_hint(self.watch_tv, ("(add an expression)", "e.g. n + 1", ""))
                return
            for r in self.session.watch(self.watch_list):
                self.watch_tv.insert("", "end", values=(r["expr"], r["value"], r["type"]))

        def _refresh_loc(self):
            tr = self.session.traversal
            nid = tr.state.nid
            st = self.session.sidecar.step(nid)
            if not st:
                self.src.config(state=NORMAL)
                self.src.delete("1.0", END)
                self.src.insert("1.0", tr.state.function or "(no source)")
                self.src.config(state=DISABLED)
                self.status.config(text=f"{tr.state.function or '?'} nid {nid}")
                return
            file = st.get("file")
            path = file or self.session.sidecar.load().get("main_file", "")
            lines = _built_lines(path if not file else file)
            line = st.get("line", 1)
            self.src.config(state=NORMAL)
            self.src.delete("1.0", END)
            rows = source_line_at(lines or [""], line, width=6)
            self._src_lo = max(1, line - 6)
            for lineno, text, is_cur in rows:
                start = self.src.index("end-1c")
                bp_state = self._bp_state(file, lineno)
                dot = "●" if bp_state == "on" else "○" if bp_state == "off" else " "
                tag = "cur" if is_cur else "bp" if bp_state == "on" else "off" if bp_state == "off" else ""
                if tag:
                    self.src.insert(END, f"{dot} {lineno:>4} │ {text}\n", (tag,))
                else:
                    self.src.insert(END, f"{dot} {lineno:>4} │ {text}\n")
                if is_cur:
                    self.src.see(start)
            self.src.config(state=DISABLED)
            expr = self.session.step_expr()
            val_txt = f"  expr→{expr[1]}" if expr else ""
            self.status.config(
                text=f"[{tr.state.function or '?'}] {os.path.basename(file or '?')}:{line}  nid {nid}{val_txt}"
            )

        def _is_bp_line(self, file, line):
            return self._bp_state(file, line) is not None

        def _bp_state(self, file, line):
            for bp in self.session.bps.values():
                if bp.file == file and bp.line == line:
                    return "on" if bp.enabled else "off"
            return None

        def _refresh_bps(self):
            for it in self.bps.get_children():
                self.bps.delete(it)
            for bp in self.session.bps.values():
                if bp.bp_id < 0:
                    continue
                loc = bp.location or f"{bp.file}:{bp.line}"
                tag = () if bp.enabled else ("off",)
                self.bps.insert(
                    "",
                    "end",
                    values=(bp.bp_id, "on" if bp.enabled else "off", loc),
                    tags=tag,
                )

        # -- detail-on-demand dialogs ------------------------------------
        def _show_help(self, _e=None):
            self._detail(
                "Keyboard shortcuts",
                "\n".join(
                    (
                        "F5          continue",
                        "Pause       interrupt a running program",
                        "F10         step over",
                        "F11         step into",
                        "⇧F11        step out",
                        "⇧F5         stop (kill the program)",
                        "F9          toggle breakpoint on the current line",
                        "⌘R (Ctrl-R) rerun (keeps breakpoints)",
                        "⌘/ (Ctrl-/) this help",
                        "⌅ in Input box  send a stdin line to the program",
                        "click source line     add / enable / disable a breakpoint",
                        "double-click source   run to that line (run-to-cursor)",
                        "Breakpoints panel: Del removes, double-click toggles",
                        "click a call-stack row   show that frame's locals",
                        "double-click   detail for a frame / variable / path node",
                    )
                ),
            )

        def _show_stack_detail(self, evt):
            iid = evt.widget.identify_row(evt.y)
            fr = self._frames_map.get(iid)
            if not fr:
                return
            lines = [
                f"function   {fr.function}",
                f"depth      #{fr.depth}",
                f"node nid   {fr.nid}",
            ]
            st = self.session.sidecar.step(fr.nid)
            if st:
                loc = f"{st.get('file')}:{st.get('line')}"
                col = st.get("col")
                if col:
                    loc += f":{col}"
                lines.append(f"step       {st.get('kind', '')} @ {loc}")
                src = self.session.sidecar.source(st.get("file", ""))
                if src:
                    src_lines = src.splitlines()
                    if 0 < st.get("line", 0) <= len(src_lines):
                        lines.append(f"source     {src_lines[st['line'] - 1]}")
            for f in self.session.sidecar.load().get("functions", []):
                if f.get("name") == fr.function:
                    params = f.get("params", [])
                    types = f.get("param_types", {})
                    if params:
                        sig = ", ".join(f"{p}: {types.get(p, '?')}" for p in params)
                        lines.append(f"params     {sig}")
                    break
            self._detail(f"Frame #{fr.depth}: {fr.function}", "\n".join(lines))

        def _show_var_detail(self, evt):
            iid = evt.widget.identify_row(evt.y)
            v = self._vars_map.get(iid)
            if not v:
                return
            lines = [
                f"name       {v.name}",
                f"type       {v.value.cpy_type or '?'}",
                f"status     {v.status or 'same'}",
            ]
            if v.is_argument:
                lines.append("kind       argument")
            lines.append(f"value      {v.value.display}")
            if v.status == "changed":
                lines.append(f"prev       {v.prev_value}")
            if getattr(v.value, "address", 0):
                lines.append(f"address    0x{v.value.address:x}")
            fn = self.session.traversal.state.function
            for box in self.session.sidecar.boxes(fn or ""):
                if box.get("name") == v.name:
                    lines.append(
                        f"slot       {box.get('type', '?')} @ {box.get('size', '?')} bytes"
                    )
                    break
            raw = getattr(v.value, "raw", None)
            if isinstance(raw, int):
                lines.append(f"raw        {raw} (0x{raw:x})")
            if v.value.children:
                lines.append(f"children   {len(v.value.children)}")
                for c in v.value.children[:8]:
                    lines.append(f"  · {c.display}")
            self._detail(f"Variable: {v.name}", "\n".join(lines))

        def _show_rec_detail(self, evt):
            iid = evt.widget.identify_row(evt.y)
            r = self._rec_map.get(iid)
            if not r:
                return
            lines = [
                f"function   {r['function']}",
                f"path depth {r['depth']}",
                f"repeated   {r['rec_depth']}× down the path",
                f"visits     {r['visits']} (total entries so far)",
                f"current    {'yes' if r['current'] else 'no'}",
            ]
            self._detail(f"Call-path node: {r['function']}", "\n".join(lines))

        def _detail(self, title, text):
            w = Toplevel(self.root)
            w.title(title)
            w.configure(bg=THEME["panel"])
            w.transient(self.root)
            w.geometry(f"+{self.root.winfo_rootx() + 40}+{self.root.winfo_rooty() + 40}")
            body = Text(
                w,
                wrap="word",
                font=("Menlo", 11),
                width=64,
                height=12,
                bg=THEME["field"],
                fg=THEME["fg"],
                insertbackground=THEME["insert"],
                selectbackground=THEME["sel_bg"],
                selectforeground=THEME["fg"],
                relief="flat",
                padx=8,
                pady=8,
            )
            body.insert("1.0", text)
            body.config(state=DISABLED)
            body.pack(fill=BOTH, expand=True)
            ttk.Button(w, text="Close", command=w.destroy).pack(pady=4)
            w.bind("<Escape>", lambda _e: w.destroy())

        def _console(self, text: str):
            self.console.config(state=NORMAL)
            self.console.insert(END, text)
            self.console.see(END)
            self.console.config(state=DISABLED)

        def _on_close(self):
            try:
                if self.session is not None:
                    self.session.kill()
            except Exception:
                pass
            self.root.destroy()

        def mainloop(self):
            self.root.mainloop()

        def quit(self):
            self._on_close()

    def _boolvar():
        from tkinter import BooleanVar
        return BooleanVar(value=True)

    app = DebugApp(session=session)
    if on_session is not None:
        on_session(app.session)
    return app