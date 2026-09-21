"""Pure, display-free GUI helpers."""

from cpdb.gui.app import parse_breakpoint_spec, source_line_at


def test_parse_line_only():
    assert parse_breakpoint_spec("12", "/a/b/fib.cpy") == ("/a/b/fib.cpy", 12)


def test_parse_file_line():
    f, line = parse_breakpoint_spec("fib.cpy:9", "/default/x.cpy")
    assert line == 9
    assert f == "fib.cpy"


def test_source_window_markers():
    lines = ["a", "b", "c", "d", "e"]
    rows = source_line_at(lines, 3, width=1)
    assert rows[0] == (2, "b", False)
    assert rows[1] == (3, "c", True)
    assert rows[2] == (4, "d", False)


def test_source_window_clamps_at_top_and_bottom():
    lines = list("abcdef")
    top = source_line_at(lines, 1, width=3)
    assert top[0][0] == 1
    bot = source_line_at(lines, 6, width=3)
    assert bot[-1][0] == 6
