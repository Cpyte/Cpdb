"""In-process debug AOT build for CPyte programs.

Drives the ``cpyte`` library (installed as a package; only ``import cpyte`` /
``from cpyte import ...`` — never cpyte's internal modules directly):

* :func:`cpyte.parse_and_analyze` → AST + semantic analysis,
* :func:`cpyte.emit_program` → LLVM IR instrumented with step tracers
  (``cpdbd_t_<nid>``) driven by the CPDB AST model,
* :func:`cpyte.run_aot` → object + native link.

The same parsed tree object is used for both the AST model and the emitter so
that ``id(node)`` keys line up between model and tracer emission.  A
``<output>.cpdb.json`` sidecar is written with everything the debugger needs
(step nodes, nid/function table, per-function debug-box slot maps).
"""

from __future__ import annotations

import json
import os

from cpyte import (
    CpyteCompileError,
    collect_frameworks,
    detect_nogc,
    emit_program,
    find_workspace_root,
    host_default_pic,
    parse_and_analyze,
    run_aot,
)
from cpyte import Linker, LinkerNotFoundError  # noqa: F401  (re-export)

from cpdb import compiler_hooks
from cpdb.astmodel import _is_for_dict, build_ast_model

# Layer expression-value tracing onto cpyte's emitter the moment cpdb is
# imported.  Every hook is gated on cpyte's own ``debug_instrument`` flag, so
# only the debug builds cpdb drives ever carry the extra ``cpdbd_val`` store;
# plain cpyte compiles stay untouched.  Non-fatal if cpyte internals drift.
compiler_hooks.install()


class CompilerError(Exception):
    pass


def debug_build(
    source_path,
    output=None,
    opt_level=0,
    no_gc=False,
    no_userspace=False,
    pic=None,
    lto=False,
    frameworks=None,
):
    """Parse, model, instrument, AOT-build and emit the debug sidecar.

    Returns a ``BuildResult`` with ``binary``, ``model`` and the path of the
    written sidecar. Raises ``CompilerError`` on any failure.
    """
    source_path = os.path.abspath(source_path)
    with open(source_path) as f:
        source = f.read()

    if no_gc:
        source, no_gc = source, True
    else:
        source, no_gc = detect_nogc(source)

    enable_extensions = not no_userspace

    try:
        parsed, generic_instantiations, _warnings = parse_and_analyze(
            source,
            enable_extensions=enable_extensions,
            no_gc=no_gc,
            filepath=source_path,
            workspace_root=find_workspace_root(source_path),
        )
    except CpyteCompileError as e:
        raise CompilerError(str(e)) from e

    model = build_ast_model(parsed, source_path)

    try:
        prog, src_files, c = emit_program(
            parsed,
            generic_instantiations=generic_instantiations,
            no_userspace=no_userspace,
            enable_extensions=enable_extensions,
            no_gc=no_gc,
            use_native_eh=True,
            debug_instrument=True,
            debug_nids=model.nid_by_id,
            debug_step_ids=model.step_ids,
        )
    except CpyteCompileError as e:
        raise CompilerError(str(e)) from e

    if pic is None:
        pic = host_default_pic()

    if frameworks is None:
        frameworks = collect_frameworks(parsed)

    out_base = (
        output
        if output
        else (source_path.rsplit(".", 1)[0] if "." in source_path else "a")
    )
    obj_file = out_base + ".o"

    try:
        run_aot(
            prog,
            output=obj_file,
            opt_level=opt_level,
            src_files=src_files or None,
            no_userspace=no_userspace,
            pic=pic,
            lto=lto,
            frameworks=frameworks,
        )
    except SystemExit as e:
        raise CompilerError(f"aot error: {e}") from e
    except Exception as e:
        raise CompilerError(f"aot error: {type(e).__name__}: {e}") from e

    binary = out_base.rsplit(".", 1)[0] if "." in out_base else out_base
    metadata_path = binary + ".cpdb.json"
    metadata = build_sidecar(model, c)
    with open(metadata_path, "w") as f:
        json.dump(metadata, f, indent=1, sort_keys=True)

    return BuildResult(
        binary=binary,
        object_file=obj_file,
        model=model,
        emitter=c,
        metadata_path=metadata_path,
    )


class BuildResult:
    def __init__(self, binary, object_file, model, emitter, metadata_path):
        self.binary = binary
        self.object_file = object_file
        self.model = model
        self.emitter = emitter
        self.metadata_path = metadata_path


def _dbg_type_size(ty: str) -> int:
    """Best-effort byte size for a CPyte type of a debug-box slot.

    CPyte `int` is i32 and `bool`/`char` are i1/i8; strings/dynamics/lists are
    pointers (8). `float`/`double` lower to LLVM `double` (8).
    """
    # cpyte lowers `float`/`double` to an 8-byte LLVM double (see
    # cpyte.bytecoding.llvm_type); reading float locals as 4 bytes showed an
    # integer bit pattern instead of the number.
    if ty in ("bool", "char", "i8", "int8"):
        return 1  # cpyte lowers bool to i1 and char/uint8 to i8
    if ty in ("i16", "int16", "uint16"):
        return 2
    if ty in ("float32", "f32"):
        return 4
    if ty in ("int", "i32"):
        return 4
    return 8  # i64/long/double/pointers/dynamic values


def _step_target_name(node) -> str | None:
    """Read the variable name a step binds (Assign/VarDecl/For) for the sidecar.

    Lets the debugger tell *which* name an assignment verdict produced, so the
    Insight view can keep a per-name binding history across reuses.
    """
    if not hasattr(node, "get") and not hasattr(node, "target"):
        return None
    if _is_for_dict(node):
        v = node.get("var")
        return v if isinstance(v, str) else getattr(v, "name", None)
    kind = type(node).__name__
    if kind not in ("Assign", "VarDecl"):
        return None
    if kind == "VarDecl":
        # VarDecl carries its name directly; unlike Assign it has no `target`.
        return getattr(node, "name", None)
    t = getattr(node, "target", None)
    if isinstance(t, str):
        return t
    return getattr(t, "name", None)


def build_sidecar(model, emitter):
    """Serialize the data the debugger needs from the model + emitter."""
    files = [os.path.abspath(f) for f in model.files]
    functions = []
    for name, f in model.functions.items():
        functions.append(
            {
                "name": name,
                "funcdef_nid": f.funcdef_nid,
                "params": list(f.params),
                "param_types": dict(zip(f.params, f.param_types)),
            }
        )

    boxes = {}
    slot_types = getattr(emitter, "_dbg_box_types", {})
    for name, box in getattr(emitter, "_dbg_box_slots", {}).items():
        entries = (
            {
                "name": slot,
                "slot": i,
                "type": slot_types.get(name, {}).get(slot, ""),
                "size": _dbg_type_size(slot_types.get(name, {}).get(slot, "")),
            }
            for i, slot in enumerate(box)
        )
        boxes[name] = sorted(entries, key=lambda d: d["slot"])

    types_by_fn = {
        fn: {entry["name"]: entry["type"] for entry in entries}
        for fn, entries in boxes.items()
    }
    steps = []
    for s in model.steps:
        step = {
            "nid": s.nid,
            "function": s.function,
            "index": s.index,
            "file": os.path.abspath(s.span.file) if s.span.file else None,
            "line": s.span.line,
            "col": s.span.col,
            "kind": type(s.node).__name__ if not _is_for_dict(s.node) else "For",
        }
        name = _step_target_name(s.node)
        if name:
            step["name"] = name
            step["type"] = types_by_fn.get(s.function, {}).get(name, "")
        steps.append(step)

    sources = {}
    for fp in files:
        try:
            with open(fp) as f:
                sources[fp] = f.read()
        except OSError:
            sources[fp] = ""

    return {
        "format": "cpdb.jp0",
        "main_file": os.path.abspath(model.main_file) if model.main_file else None,
        "files": files,
        "source": sources,
        "functions": functions,
        "steps": steps,
        "nid_max": model.next_nid - 1,
        "boxes": boxes,
    }
