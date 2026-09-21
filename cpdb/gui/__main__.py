"""``python -m cpdb.gui [options] file.cpy`` — launch the GUI debugger."""

import argparse
import sys


def main(argv=None):
    from cpdb.cli import _build_opts, _run_opts, build_and_session

    p = argparse.ArgumentParser(
        prog="cpy debug-gui", description="Thonny-style CPyte debugger"
    )
    _build_opts(p)
    _run_opts(p)
    args = p.parse_args(argv)

    from cpdb.gui import build

    session, _ = build_and_session(args)
    app = build(args.source, session=session)
    app.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
