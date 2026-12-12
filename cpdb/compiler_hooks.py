"""Expression-value tracing, injected into cpyte when cpdb is imported.

CPybte's AOT emitter already ships an opt-in step-tracer layer
(``debug_instrument``) that cpdb's own debug builds turn on — statement
*capture* is a compiler feature, but the extra per-expression *value* capture
we want for Thonny-style stepping is layered on top of it *from here* rather
than baked into the compiler sources in the WEW tree.  That keeps plain
``cpyte`` compiles byte-for-byte identical: every hook checks
``self.debug_instrument`` first, so only binaries cpdb builds for debugging
ever get the extra ``cpdbd_val`` store.

The instrumented statements and what they record into the ``cpdbd_val``
global (an ``i64`` the debugger reads at each stop): a ``cpdbd_val_seq``
counter is bumped on every store so a repeated verdict (same nid/value in a
loop) is still recognisably a new one.

* ``if`` / ``while``  -> the condition's truth value (0/1), written on every
  evaluation — so each loop-head stop shows the decision that drove it. The
  truth value is the one the branch actually used; re-emitting the condition
  to get a raw integer would duplicate its side effects;
* ``x = <expr>`` with a local variable target -> the assigned value.

Only the *last* contribution survives (one global), which is exactly what the
steppable model needs: the debugger stops at statement N+1 with ``cpdbd_val``
holding the value produced by statement N.

Installation is version-guarded and non-fatal: if any hook point is missing
(cpyte internals changed) value tracing silently degrades to off instead of
breaking compilation.
"""

from __future__ import annotations

import logging

log = logging.getLogger(__name__)

_installed = False
_LLVM = None


def _is_unsigned_cpyte_type(t: str) -> bool:
    """CPyte type names that must be zero-extended into the i64 trace slot."""
    t = (t or "").lower()
    return t.startswith(("uint", "unsigned", "u8", "u16", "u32", "u64"))


def install() -> bool:
    """Apply the hooks to ``cpyte.bytecoding.LLVM`` once.

    Returns True when the hooks are live.  Safe to call repeatedly.
    """
    global _installed, _LLVM
    if _installed:
        return True
    try:
        import cpyte
    except Exception:
        return False

    mod = getattr(cpyte, "bytecoding", None)
    Emitter = getattr(mod, "LLVM", None)
    if Emitter is None:
        return False

    for cls in ("_truthy_expr", "emit_assign", "_dbg_emit_tracer"):
        if not hasattr(Emitter, cls):
            return False
    for cls in ("If", "While", "Assign", "Variable", "ir", "_i64", "_EMIT_REGISTRY"):
        if not hasattr(mod, cls):
            return False

    # -- new methods -------------------------------------------------------
    def _dbg_val_nid_gv(self):
        gv = getattr(self, "_dbg_val_nid_global", None)
        if gv is None:
            gv = mod.ir.GlobalVariable(self.module, mod._i32, name="cpdbd_val_nid")
            gv.initializer = mod.ir.Constant(mod._i32, 0)
            gv.align = 4
            self._dbg_val_nid_global = gv
        return gv

    def _dbg_val_gv(self):
        gv = getattr(self, "_dbg_val_global", None)
        if gv is None:
            gv = mod.ir.GlobalVariable(self.module, mod._i64, name="cpdbd_val")
            gv.initializer = mod.ir.Constant(mod._i64, 0)
            gv.align = 8
            self._dbg_val_global = gv
        return gv

    def _dbg_val_seq_gv(self):
        gv = getattr(self, "_dbg_val_seq_global", None)
        if gv is None:
            gv = mod.ir.GlobalVariable(self.module, mod._i64, name="cpdbd_val_seq")
            gv.initializer = mod.ir.Constant(mod._i64, 0)
            gv.align = 8
            self._dbg_val_seq_global = gv
        return gv

    def _dbg_store_val(self, raw, nid: int, signed: bool = True):
        """Store ``(nid, value)`` into the ``cpdbd_val_nid``/``cpdbd_val``
        globals (best-effort; skips values not representable as i64).

        Narrow signed integers must be sign-extended: zero-extending ``-1``
        would make the debugger report ``18446744073709551615``. i1 truth
        values are the exception (bit pattern ``1`` means *true*, not -1).
        """
        if not getattr(self, "debug_instrument", False):
            return
        try:
            if self.builder is None or self.builder.block.is_terminated:
                return
            v = raw
            ty = getattr(v, "type", None)
            if ty is None:
                return
            if ty == mod._i64:
                pass
            elif isinstance(ty, mod.ir.IntType):
                if ty.width > 64:
                    v = self.builder.trunc(v, mod._i64)
                elif ty.width == 1 or not signed:
                    v = self.builder.zext(v, mod._i64)
                else:
                    v = self.builder.sext(v, mod._i64)
            elif isinstance(ty, mod.ir.PointerType):
                v = self.builder.ptrtoint(v, mod._i64)
            else:
                return  # floats / structs are not representable as i64
            self.builder.store(v, self._dbg_val_gv())
            self.builder.store(
                mod.ir.Constant(mod._i32, nid), self._dbg_val_nid_gv()
            )
            seq = self._dbg_val_seq_gv()
            self.builder.store(
                self.builder.add(
                    self.builder.load(seq), mod.ir.Constant(mod._i64, 1)
                ),
                seq,
            )
        except Exception as e:
            log.debug("cpdb value store skipped: %s", e)

    # -- wrappers ----------------------------------------------------------
    _orig_tracer = Emitter._dbg_emit_tracer
    _orig_truthy = Emitter._truthy_expr
    _orig_assign = Emitter.emit_assign

    def _dbg_emit_tracer(self, node, nid):
        # Every step-tracer call closes a pending capture window (kills the
        # state left behind by a condition we could not capture, e.g. a
        # const-folded `if`) and opens a new one for If/While statements.
        self._dbg_pending = None
        res = _orig_tracer(self, node, nid)
        if getattr(self, "debug_instrument", False) and isinstance(
            node, (mod.If, mod.While)
        ):
            cond = getattr(node, "cond", None)
            if cond is not None:
                self._dbg_pending = (nid, cond)
        return res

    def _truthy_expr(self, node):
        res = _orig_truthy(self, node)
        if not getattr(self, "debug_instrument", False):
            return res
        pending = getattr(self, "_dbg_pending", None)
        if pending is None or pending[1] is not node:
            return res
        self._dbg_pending = None
        try:
            if self.builder is None or self.builder.block.is_terminated:
                return res
            # `res` is the exact i1 the branch consumed. Re-emitting `node`
            # would evaluate the condition a second time (duplicate input(),
            # calls, side effects) and could record a different verdict.
            self._dbg_store_val(res, pending[0], signed=False)
        except Exception as e:
            log.debug("cpdb condition capture skipped: %s", e)
        return res

    def emit_assign(self, node):
        res = _orig_assign(self, node)
        if not getattr(self, "debug_instrument", False):
            return res
        try:
            target = getattr(node, "target", None)
            if not isinstance(target, mod.Variable):
                return res
            name = target.name
            if self.builder is None or self.builder.block.is_terminated:
                return res
            nid = self.debug_nids.get(id(node))
            if nid is None or id(node) not in self.debug_step_ids:
                return res
            # Read the slot BACK after the store: this yields the exact value
            # the assignment stored (correct for self-referential `x = x + 5`,
            # where re-emitting the RHS would load x *post*-store and
            # over-compute, and would duplicate any side effects in the RHS).
            ptr = self.locals.get(name)
            if ptr is None:
                return res
            declared = (getattr(self, "local_types", {}) or {}).get(name) or ""
            declared = declared or (getattr(node.value, "inferred_type", None) or "")
            signed = not _is_unsigned_cpyte_type(declared)
            self._dbg_store_val(self.builder.load(ptr), nid, signed=signed)
        except Exception as e:
            log.debug("cpdb assign value capture skipped: %s", e)
        return res

    Emitter._dbg_emit_tracer = _dbg_emit_tracer
    Emitter._truthy_expr = _truthy_expr
    Emitter.emit_assign = emit_assign
    Emitter._dbg_val_nid_gv = _dbg_val_nid_gv
    Emitter._dbg_val_gv = _dbg_val_gv
    Emitter._dbg_val_seq_gv = _dbg_val_seq_gv
    Emitter._dbg_store_val = _dbg_store_val
    # Statement dispatch goes through the module-level registry (not the
    # class attribute), so point Assign's slot at our wrapper too.
    mod._EMIT_REGISTRY[mod.Assign] = emit_assign
    _LLVM = Emitter
    _installed = True
    return True