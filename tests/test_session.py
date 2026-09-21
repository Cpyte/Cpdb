"""Unit tests for session call stack / recursion tree / var diffs / stdin
feed — no debugger or real binary required."""

import json
import os
import struct
import tempfile
from types import SimpleNamespace

from cpdb.model import StopReason
from cpdb.session import CPDBSession, CallFrame, Sidecar, parse_backtrace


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
    rows = s.recursion_tree()
    by = {(r["function"], r["depth"]): r for r in rows}
    assert by[("main", 0)]["visits"] == 1
    assert by[("fib", 1)]["rec_depth"] == 2
    assert by[("fib", 2)]["current"] is True

    rows2 = s.recursion_tree()  # a second stop on the same path
    by2 = {(r["function"], r["depth"]): r for r in rows2}
    assert by2[("main", 0)]["visits"] == 2


def test_recursion_rows_are_root_first(tmp_path):
    s = _session(str(tmp_path))
    s._frames = [CallFrame(0, "fib", 1), CallFrame(1, "fib", 1), CallFrame(2, "main", 2)]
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