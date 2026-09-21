"""Thonny-style GUI debugger for the CPDB native session.

The GUI is a thin shell over :class:`cpdb.session.CPDBSession` (the exact same
object the CLI drives): Step-over/into/out, Continue, source view with the
current line highlighted and breakpoint markers, a variables tree and a
captured program-output console. No backend logic lives here.

Start with::

    python -m cpdb.gui [options] file.cpy

or from Python::

    from cpdb.gui import build
    app = build("program.cpy", session=session)
    app.mainloop()
"""

from .app import build, make_request, parse_breakpoint_spec, source_line_at

__all__ = ["build", "make_request", "parse_breakpoint_spec", "source_line_at"]
