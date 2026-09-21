"""Phase 1 — the iterative AST traversal engine.

The debugger's conceptual execution model is a traversal of the CPyte AST,
NOT an LLVM instruction trace.  Native debugging facilities are the execution
backend; this engine decides *which* AST node we are at and *where* the next
logical stop is.

State is kept in an explicit, host-recursion-free traversal stack so deeply
nested / deeply recursive CPyte programs debug without consuming host stack.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .astmodel import AstModel, FunctionInfo, StepNode, statement_children_of

try:
    from cpyte import (
        Break,
        Call,
        Continue,
        FuncDef,
        If,
        Raise,
        Return,
        Switch,
        Try,
        While,
    )
except Exception:  # pragma: no cover
    Call = If = Switch = Try = While = FuncDef = object
    Break = Continue = Raise = Return = object

__all__ = [
    "StopReason",
    "StopTarget",
    "TraversalEngine",
    "TraversalFrame",
    "TraversalState",
]


class StopReason:
    PROGRAM_ENTRY = "program-entry"
    STEP = "step"
    BREAKPOINT = "breakpoint"
    PAUSE = "pause"
    EXCEPTION = "exception"
    RUNTIME_ERROR = "runtime-error"
    PROCESS_EXIT = "process-exit"


@dataclass
class TraversalFrame:
    """One level of the explicit AST traversal stack.

    Mirrors the spec's TraversalFrame: the node, its parent, the CPyte scope,
    the child being processed (child_index), and entry/exit state.
    """

    ast_node: Any
    nid: int
    parent: TraversalFrame | None
    scope: Any  # DebugScopeNode
    child_index: int = 0
    entry_state: dict | None = None
    exit_state: dict | None = None
    function: str = ""
    kind: str = ""

    def __repr__(self) -> str:
        nm = type(self.ast_node).__name__
        return f"<TF {self.kind}:{nm} #{self.nid}>"


@dataclass
class StopCandidate:
    function: str
    nid: int

    @property
    def symbol(self) -> str:
        return f"cpdbd_t_{self.nid}"

    def __repr__(self) -> str:
        return f"<StopCandidate fn={self.function} nid={self.nid}>"


@dataclass
class StopTarget:
    """Where a resume should stop: one or more candidate tracer nodes.  The
    backend arms a breakpoint per candidate and stops at the first hit."""

    reason: str
    candidates: list[StopCandidate] = field(default_factory=list)

    def __repr__(self) -> str:
        return f"<StopTarget {self.reason} {self.candidates}>"


@dataclass
class TraversalState:
    """Cumulative traversal state after a stop (what the UI reflects)."""

    nid: int = -1
    function: str = ""
    scope_path: list = field(default_factory=list)
    stack: list[TraversalFrame] = field(default_factory=list)
    parent_chain: list = field(default_factory=list)
    reason: str = ""


class TraversalEngine:
    """Pure AST-side engine: converts native stops into AST positions and user
    step requests into StopTargets. No native knowledge lives here."""

    def __init__(self, model: AstModel):
        self.model = model
        self.reset()

    def reset(self):
        self.state = TraversalState()

    # ------------------------------------------------------------------
    # Stop derivation
    # ------------------------------------------------------------------
    def on_stop(
        self, nid: int, function_hint: str = "", reason: str = StopReason.STEP
    ) -> TraversalState:
        step = self.model.step_by_nid(nid)
        function = function_hint or (step.function if step else "")
        if not function or function not in self.model.functions:
            function = self.model.function_of(nid) or ""
        frames: list[TraversalFrame] = []
        chain = self.model.parent_chain(nid)
        scope = self.model.scope_of_nid(nid)
        prev: TraversalFrame | None = None
        for inf in chain:
            fn = self.model.function_of(inf.nid)
            frame = TraversalFrame(
                ast_node=inf.node,
                nid=inf.nid,
                parent=prev,
                scope=self.model.scope_of_nid(inf.nid),
                function=fn or function,
                kind=inf.kind,
            )
            frames.append(frame)
            prev = frame

        self.state = TraversalState(
            nid=nid,
            function=function,
            scope_path=scope.path() if scope else [],
            stack=frames,
            parent_chain=chain,
            reason=reason,
        )
        return self.state

    def current_step(self) -> StepNode | None:
        return self.model.step_by_nid(self.state.nid)

    # ------------------------------------------------------------------
    # Structural successor computation
    # ------------------------------------------------------------------
    def successor(self, nid: int) -> StepNode | None:
        """Next executed statement node in the same function, following CPyte
        control-flow structure (branches end at their owner's successor)."""
        cur = self.model.info_of(nid)
        if cur is None:
            return None
        seen: set[int] = set()
        while cur is not None and cur.nid not in seen:
            seen.add(cur.nid)
            # terminators: control never reaches the lexical successor
            if isinstance(cur.node, (Return, Break, Continue, Raise)):
                return None
            parent = (
                self.model.info_of(cur.parent_nid) if cur.parent_nid != -1 else None
            )
            if parent is None:
                return None
            owner = parent.node
            pos = _identity_index(statement_children_of(owner), cur.node)
            if pos is None:
                # cur is not directly one of owner's statements (expression or
                # deferred subtree) -> climb to the owner's continuation
                cur = parent
                continue
            if isinstance(owner, If):
                body = list(getattr(owner, "body", None) or [])
                orelse = list(getattr(owner, "orelse", None) or [])
                for branch in (body, orelse):
                    i = _identity_index(branch, cur.node)
                    if i is not None:
                        if i + 1 < len(branch):
                            return self._step(branch[i + 1])
                        cur = parent  # end of branch -> after the if
                        break
                continue
            if isinstance(owner, Try):
                bl = list(getattr(owner, "body", None) or [])
                candidates: list[Any] = [bl]
                for h in getattr(owner, "handlers", None) or []:
                    candidates.append(list(getattr(h, "body", None) or []))
                for branch in candidates:
                    i = _identity_index(branch, cur.node)
                    if i is not None:
                        if i + 1 < len(branch):
                            return self._step(branch[i + 1])
                        cur = parent
                        break
                continue
            if isinstance(owner, Switch):
                for _val, body in getattr(owner, "cases", None) or []:
                    i = _identity_index(list(body), cur.node)
                    if i is not None:
                        if i + 1 < len(body):
                            return self._step(body[i + 1])
                        cur = parent
                        break
                continue
            # sequential bodies (FuncDef, While, for-dict, block)
            if pos + 1 < len(statement_children_of(owner)):
                return self._step(statement_children_of(owner)[pos + 1])
            # last statement of a loop body: successor of the loop itself
            cur = parent
        return None

    def _step(self, node: Any) -> StepNode | None:
        nid = self.model.nid_of(node)
        if nid == -1:
            return None
        step = self.model.step_by_nid(nid)
        return step

    def _same_height_block(self, owner: Any, node: Any) -> tuple[list[Any] | None, int]:
        """(block, index) of `node` inside `owner`, treating If/Try/Switch
        branches as DISTINCT blocks (the flattened statement_children_of would
        let a step-over cross into the other, never-executed branch)."""
        if isinstance(owner, If):
            for branch in (
                list(getattr(owner, "body", None) or []),
                list(getattr(owner, "orelse", None) or []) if getattr(owner, "orelse", None) else [],
            ):
                i = _identity_index(branch, node)
                if i is not None:
                    return branch, i
            return None, -1
        if isinstance(owner, Try):
            branches = [list(getattr(owner, "body", None) or [])]
            for h in getattr(owner, "handlers", None) or []:
                branches.append(list(getattr(h, "body", None) or []))
            for branch in branches:
                i = _identity_index(branch, node)
                if i is not None:
                    return branch, i
            return None, -1
        if isinstance(owner, Switch):
            for _val, body in getattr(owner, "cases", None) or []:
                branch = list(body)
                i = _identity_index(branch, node)
                if i is not None:
                    return branch, i
            return None, -1
        block = statement_children_of(owner)
        i = _identity_index(block, node)
        return (block, i) if i is not None else (None, -1)

    # ------------------------------------------------------------------
    # Step over specific next candidate system
    # ------------------------------------------------------------------
    def next_logical(self, nid : int) -> StepNode | None:
        """Next statement at the SAME nesting height as `nid`.

        Only siblings within the current block qualify: compound bodies and
        callees are never entered (that is step_into's job).  When the block
        ends the walk climbs through the enclosing construct and, once a
        function body is exhausted, returns None so step_over can return
        ("step out") instead of jumping to some unrelated next-executed node.
        """
        seen: set[int] = set()
        cur = self.model.info_of(nid)
        while cur is not None and cur.nid not in seen:
            seen.add(cur.nid)
            if isinstance(cur.node, (Return, Break, Continue, Raise)):
                return None  # terminator: no same-height successor -> step out
            parent = (
                self.model.info_of(cur.parent_nid) if cur.parent_nid != -1 else None
            )
            if parent is None:
                return None
            block, i = self._same_height_block(parent.node, cur.node)
            if block is None:
                cur = parent  # expression-level / deferred subtree -> climb
                continue
            for j in range(i + 1, len(block)):
                st = self._step(block[j])
                if st is not None:
                    return st
            cur = parent  # last statement of this block -> construct's height
        return None

    # ------------------------------------------------------------------
    # Step target resolution
    # ------------------------------------------------------------------
    def step_over(self, nid: int) -> StopTarget:
        """Execute the current AST operation; stop at the next statement in the
        current scope (candidates include enclosing loop tracers so a step over
        the last body statement stops at loop head when the loop repeats)."""
        target = self.next_logical(nid)
        cands: list[StopCandidate] = []
        if target is not None:
            cands.append(StopCandidate(target.function, target.nid))
        for loop in self._enclosing_loops(nid):
            cands.append(StopCandidate(loop.function, loop.nid))
        # Dedup
        seen = set()
        uniq = []
        for c in cands:
            if (c.function, c.nid) not in seen:
                seen.add((c.function, c.nid))
                uniq.append(c)
        if not uniq:
            return self.step_out(nid)
        return StopTarget(reason=StopReason.STEP, candidates=uniq)

    def step_into(self, nid: int) -> StopTarget:
        caller = self._call_target(nid)
        if caller is not None:
            return StopTarget(
                reason="step-into",
                candidates=[StopCandidate(caller.name, caller.funcdef_nid)],
            )
        # compound construct: descend into branches first
        node = self.model.node_of(nid)
        descend: list[Any] = []
        if isinstance(node, If):
            descend = list(getattr(node, "body", None) or []) + (
                list(getattr(node, "orelse", None) or [])
                if getattr(node, "orelse", None)
                else []
            )
        elif isinstance(node, (While,)) or (
            isinstance(node, dict) and node.get("type") == "for"
        ):
            bodies = node.body if not isinstance(node, dict) else node.get("body") or []
            descend = list(bodies)[:1]
        if descend:
            cands: list[StopCandidate] = []
            for stmt in descend:
                st = self._step(stmt)
                if st is not None:
                    cands.append(StopCandidate(st.function, st.nid))
            succ = self.step_over(nid)
            seen = {(c.function, c.nid) for c in cands}
            for c in succ.candidates:
                if (c.function, c.nid) not in seen:
                    cands.append(c)
            return StopTarget(reason="step-into", candidates=cands)
        return self.step_over(nid)

    def step_out(self, nid: int) -> StopTarget:
        """Exit the current function: run until the current frame returns and
        stop at the caller's next statement.

        Static approximation (pure AST, no native backtrace yet): candidate
        tracers = successors of every user-call statement in the current
        function, plus enclosing loop tracers.  For straight recursion this
        yields exactly the caller's post-call successor.  Cross-function
        step-out is refined by the session layer with a native backtrace.
        """
        step = self.model.step_by_nid(nid)
        if step is None:
            return StopTarget(reason="step-out", candidates=[])
        fn_steps = self.model.steps_by_function.get(step.function) or []
        cands: list[StopCandidate] = []
        seen: set[tuple[str, int]] = set()

        def _add(s: Optional[StepNode]) -> None:
            if s is None or (s.function, s.nid) in seen:
                return
            seen.add((s.function, s.nid))
            cands.append(StopCandidate(s.function, s.nid))

        if _iterative_calls(step.node):
            _add(self.successor(nid))

        for s in fn_steps:
            if _iterative_calls(s.node):
                _add(self.successor(s.nid))

        for loop in self._enclosing_loops(nid):
            _add(loop)

        if not cands:
            _add(self.successor(nid))
        return StopTarget(reason="step-out", candidates=cands)

    def _call_target(self, nid: int) -> FunctionInfo | None:
        node = self.model.node_of(nid)
        if node is None:
            return None
        for callee_name in _iterative_calls(node):
            fi = self.model.functions.get(callee_name)
            if fi is not None and fi.funcdef_nid != -1:
                return fi
        return None

    def _enclosing_loops(self, nid: int) -> list[StepNode]:
        chain = self.model.parent_chain(nid)
        out: list[StepNode] = []
        for inf in chain[1:]:
            node = inf.node
            is_loop = isinstance(node, While) or (
                isinstance(node, dict) and node.get("type") == "for"
            )
            if is_loop:
                st = self.model.step_by_nid(inf.nid)
                if st is not None:
                    out.append(st)
        return out


def _identity_index(lst: list[Any], node: Any) -> int | None:
    for i, x in enumerate(lst):
        if x is node:
            return i
    return None


def _iterative_calls(node: Any) -> list[str]:
    """User-callee names of Call nodes embedded in a statement, exec order."""
    out: list[str] = []
    stack: list[Any] = [node]
    seen: set[int] = set()
    while stack:
        cur = stack.pop()
        if cur is None or isinstance(cur, str):
            continue
        key = id(cur)
        if key in seen:
            continue
        seen.add(key)
        if isinstance(cur, Call):
            callee = cur.callee
            if hasattr(callee, "name"):
                out.append(callee.name)
            for a in getattr(cur, "args", None) or []:
                stack.append(a)
            continue
        if isinstance(cur, list):
            stack.extend(cur)
            continue
        if isinstance(cur, dict):
            stack.extend(cur.get("body") or [])
            continue
        for a in (
            "callee",
            "args",
            "value",
            "cond",
            "obj",
            "index",
            "left",
            "right",
            "operand",
            "expr",
            "target",
            "init",
            "size",
            "type_expr",
            "message",
            "parts",
            "funcdef",
        ):
            v = getattr(cur, a, None)
            if v is None:
                continue
            if isinstance(v, list):
                stack.extend(v)
            else:
                stack.append(v)
    return out
