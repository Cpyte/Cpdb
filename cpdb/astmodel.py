"""Phase 1 — the AST debug model.

The AST is the debugger's conceptual source of truth.  This module assigns a
stable *debug identity* to every node of a parsed CPyte program, classifies
nodes (step-stop boundaries vs. expressions vs. scopes), extracts source
spans, builds the scope tree, and produces a *linearized statement program*
(the static, emission-order sequence of step nodes) used by the iterative
traversal engine.

Every `cpdb` and compiler-integration decision keys off the ids allocated
here: the compiler emits one `cpdbd_t_<id>` native tracer symbol per step
node, and the debugger stops on exactly those symbols.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

try:
    from cpyte import (
        Assert,
        Assign,
        Break,
        ClassDef,
        Continue,
        DeferStmt,
        EnumDef,
        ExprStmt,
        FuncDef,
        If,
        Import,
        Print,
        Raise,
        Return,
        StructDef,
        Switch,
        Try,
        TypeAlias,
        VarDecl,
        While,
    )

    _HAS_CPYTE = True
except Exception:  # pragma: no cover - import probing
    _HAS_CPYTE = False
    VarDecl = Assign = Assert = Break = ClassDef = Continue = DeferStmt = object
    EnumDef = ExprStmt = FuncDef = If = Import = Print = Raise = Return = object
    StructDef = Switch = Try = TypeAlias = While = object

__all__ = [
    "AstModel",
    "AstNodeInfo",
    "DebugScopeNode",
    "FunctionInfo",
    "ScopeKind",
    "SourceSpan",
    "StepNode",
    "build_ast_model",
    "is_step_statement",
    "statement_children_of",
]


class ScopeKind(Enum):
    MODULE = "module"
    FUNCTION = "function"
    CLASS = "class"
    BLOCK = "block"
    LOOP = "loop"
    CONDITIONAL = "conditional"
    EXCEPTION = "exception"


@dataclass
class SourceSpan:
    file: str
    line: int
    col: int
    end_line: int = 0
    end_col: int = 0

    @property
    def is_valid(self) -> bool:
        return self.line > 0

    def __str__(self) -> str:
        base = f"{self.file}:{self.line}"
        if self.col > 0:
            base += f":{self.col}"
        return base


@dataclass
class DebugScopeNode:
    """A lexical scope in CPyte terms, mirroring the semantic analyzer's
    scoping (function bodies + block constructs each introduce a scope)."""

    scope_id: int
    kind: ScopeKind
    name: str
    node_nid: int
    parent: DebugScopeNode | None = None
    children: list[DebugScopeNode] = field(default_factory=list)

    def path(self) -> list[DebugScopeNode]:
        out: list[DebugScopeNode] = []
        cur: DebugScopeNode | None = self
        while cur is not None:
            out.append(cur)
            cur = cur.parent
        out.reverse()
        return out

    def __repr__(self) -> str:
        return f"<DebugScope {self.kind.value}:{self.name} s{self.scope_id}>"


@dataclass
class AstNodeInfo:
    nid: int
    node: Any
    kind: str
    span: SourceSpan
    parent_nid: int = -1
    scope_id: int = -1
    function: str = ""
    is_step: bool = False
    is_scope: bool = False
    is_function: bool = False


class StepNode:
    """A statement-level step boundary in the linearized program."""

    __slots__ = ("function", "index", "nid", "node", "span")

    def __init__(
        self, nid: int, node: Any, function: str, index: int, span: SourceSpan
    ):
        self.nid = nid
        self.node = node
        self.function = function
        self.index = index
        self.span = span

    def __repr__(self) -> str:
        return f"<Step #{self.index} fn={self.function} nid={self.nid}>"


@dataclass
class FunctionInfo:
    name: str
    funcdef_nid: int
    rettype: str | None
    params: list[str]
    param_types: list[str]
    span: SourceSpan
    steps: list[StepNode] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

_STEP_TYPES = (
    VarDecl,
    Assign,
    ExprStmt,
    Return,
    Print,
    If,
    While,
    Break,
    Continue,
    Assert,
    Raise,
    Try,
    DeferStmt,
    Switch,
)

_FOR_DICT = "for"


def _is_for_dict(node: Any) -> bool:
    return isinstance(node, dict) and node.get("type") == _FOR_DICT


def is_step_statement(node: Any) -> bool:
    if isinstance(node, _STEP_TYPES):
        return True
    return bool(_is_for_dict(node))


def _name_of(node: Any) -> str:
    return getattr(node, "name", None) or type(node).__name__


def node_span(node: Any, fallback_file: str = "") -> SourceSpan:
    if isinstance(node, dict):
        tok = node.get("_token")
    else:
        tok = getattr(node, "_token", None)
    if tok is not None:
        return SourceSpan(
            fallback_file, getattr(tok, "line", 0), getattr(tok, "column", 0)
        )
    return SourceSpan(fallback_file, 0, 0)


def _child_file(node: Any, current_file: str) -> str:
    if isinstance(node, Import) and getattr(node, "src_file", None):
        return node.src_file
    return current_file


def statement_children_of(node: Any) -> list[Any]:
    """Ordered statement/definition children of a construct (emission order)."""
    if isinstance(node, list):
        return list(node)
    if _is_for_dict(node):
        return list(node.get("body") or [])
    if isinstance(node, FuncDef):
        return list(node.body)
    if isinstance(node, ClassDef):
        return list(getattr(node, "methods", None) or [])
    if isinstance(node, If):
        kids = list(node.body)
        if node.orelse:
            kids.extend(node.orelse)
        return kids
    if isinstance(node, While):
        return list(node.body)
    if isinstance(node, Try):
        kids = list(node.body)
        for h in node.handlers or []:
            kids.extend(getattr(h, "body", None) or [])
        return kids
    if isinstance(node, Switch):
        kids: list[Any] = []
        for _val, body in node.cases:
            kids.extend(body)
        return kids
    if isinstance(node, DeferStmt):
        inner = node.body
        return [inner] if not isinstance(inner, list) else list(inner)
    return []


_EXPR_SLOTS = (
    "cond",
    "value",
    "target",
    "init",
    "expr",
    "operand",
    "obj",
    "index",
    "left",
    "right",
    "callee",
    "parts",
    "message",
    "size",
    "type_expr",
)


def _expression_children(node: Any) -> list[Any]:
    """Non-statement child nodes (expressions, struct fields, switch cases...)."""
    if isinstance(node, dict) and _is_for_dict(node):
        out: list[Any] = []
        for k in ("var", "iter"):
            v = node.get(k)
            if v is not None and not isinstance(v, str):
                out.append(v)
        return out
    out: list[Any] = []
    for a in _EXPR_SLOTS:
        v = getattr(node, a, None)
        if v is None or isinstance(v, str):
            continue
        if isinstance(v, list):
            out.extend(v)
        else:
            out.append(v)
    if isinstance(node, Switch):
        out.append(node.value)
        for _val, _body in node.cases:
            v = _val
            if v is not None:
                out.append(v)
    if isinstance(node, ClassDef):
        for f in getattr(node, "fields", None) or []:
            out.append(f)
    if isinstance(node, StructDef):
        for f in getattr(node, "fields", None) or []:
            out.append(f)
    return out


def _scope_kind_for(node: Any) -> ScopeKind:
    if isinstance(node, FuncDef):
        return ScopeKind.FUNCTION
    if isinstance(node, ClassDef):
        return ScopeKind.CLASS
    if isinstance(node, If):
        return ScopeKind.CONDITIONAL
    if isinstance(node, (While,)) or _is_for_dict(node):
        return ScopeKind.LOOP
    if isinstance(node, Try):
        return ScopeKind.EXCEPTION
    return ScopeKind.BLOCK


# ---------------------------------------------------------------------------
# AstModel
# ---------------------------------------------------------------------------


class AstModel:
    """Debug identity + scope + linearized program model of a parsed program."""

    def __init__(self) -> None:
        self.nodes: dict[int, AstNodeInfo] = {}
        self.by_object: dict[int, int] = {}
        self.scopes: list[DebugScopeNode] = []
        self.node_scope: dict[int, int] = {}
        self.functions: dict[str, FunctionInfo] = {}
        self.steps: list[StepNode] = []
        self.steps_by_function: dict[str, list[StepNode]] = {}
        self.steps_by_nid: dict[int, StepNode] = {}
        self.files: list[str] = []
        self.file_index: dict[str, int] = {}
        self.main_file: str = ""
        self.has_main: bool = False
        self.module_scope: DebugScopeNode | None = None
        self._next_nid = 1
        self._next_sid = 1
        self._next_scope_of: dict[int, int] = {}
        self._function_of: dict[int, str] = {}

    def file_id(self, path: str) -> int:
        path = path or self.main_file
        if path not in self.file_index:
            self.file_index[path] = len(self.files)
            self.files.append(path)
        return self.file_index[path]

    # -- adapters used by the debug build (emit/tracer wiring) -----------
    @property
    def nid_by_id(self) -> dict[int, int]:
        """id(node) -> nid (pass-ed to the emitter as ``debug_nids``)."""
        return self.by_object

    @property
    def step_ids(self) -> set[int]:
        """id(node) of every step statement (tracer emission set)."""
        return {id(s.node) for s in self.steps}

    @property
    def next_nid(self) -> int:
        return self._next_nid

    @property
    def by_nid(self) -> dict[int, AstNodeInfo]:
        return self.nodes

    # -- registration ----------------------------------------------------
    def _register(
        self, node: Any, parent: Any, scope: DebugScopeNode, file: str
    ) -> AstNodeInfo:
        key = id(node)
        nid = self._next_nid
        self._next_nid += 1
        parent_nid = self.by_object.get(id(parent), -1) if parent is not None else -1
        info = AstNodeInfo(
            nid=nid,
            node=node,
            kind=type(node).__name__ if not _is_for_dict(node) else "For",
            span=node_span(node, file),
            parent_nid=parent_nid,
            scope_id=scope.scope_id,
            is_step=is_step_statement(node),
            is_scope=_scope_kind_for(node) != ScopeKind.BLOCK
            or isinstance(node, ClassDef),
            is_function=isinstance(node, FuncDef),
        )
        self.nodes[nid] = info
        self.by_object[key] = nid
        self.node_scope[nid] = scope.scope_id
        return info

    def _new_scope(
        self, kind: ScopeKind, name: str, node_nid: int, parent: DebugScopeNode
    ) -> DebugScopeNode:
        s = DebugScopeNode(
            scope_id=self._next_sid,
            kind=kind,
            name=name,
            node_nid=node_nid,
            parent=parent,
        )
        self._next_sid += 1
        self.scopes.append(s)
        parent.children.append(s)
        self._next_scope_of[node_nid] = s.scope_id
        return s

    # -- lookups ---------------------------------------------------------
    def nid_of(self, node: Any) -> int:
        return self.by_object.get(id(node), -1)

    def info_of(self, nid: int) -> AstNodeInfo | None:
        return self.nodes.get(nid)

    def node_of(self, nid: int) -> Any:
        info = self.nodes.get(nid)
        return info.node if info else None

    def scope_of_nid(self, nid: int) -> DebugScopeNode | None:
        sid = self.node_scope.get(nid)
        if sid is None:
            return None
        return self.scopes[sid - 1] if 0 < sid <= len(self.scopes) else None

    def scope_of_node(self, node: Any) -> DebugScopeNode | None:
        return self.scope_of_nid(self.nid_of(node))

    def step_by_nid(self, nid: int) -> StepNode | None:
        return self.steps_by_nid.get(nid)

    def step_at(self, function: str, index: int) -> StepNode | None:
        lst = self.steps_by_function.get(function)
        if not lst or index < 0 or index >= len(lst):
            return None
        return lst[index]

    def steps_on_line(self, file: str, line: int) -> list[StepNode]:
        return [s for s in self.steps if s.span.file == file and s.span.line == line]

    def function_of(self, nid: int) -> str:
        """Name of the function (FuncDef) enclosing node `nid`."""
        cached = self._function_of.get(nid)
        if cached is not None:
            return cached
        info = self.info_of(nid)
        if info is None:
            return ""
        if info.is_function:
            name = getattr(info.node, "name", None) or ""
            self._function_of[nid] = name
            return name
        cur = info
        seen: set[int] = set()
        while cur is not None and cur.nid not in seen:
            seen.add(cur.nid)
            if cur.is_function:
                name = getattr(cur.node, "name", None) or ""
                self._function_of[nid] = name
                return name
            if cur.parent_nid == -1:
                self._function_of[nid] = ""
                return ""
            cur = self.info_of(cur.parent_nid)
        self._function_of[nid] = ""
        return ""

    def enclosing_function(self, nid: int) -> FunctionInfo | None:
        cur = self.info_of(nid)
        seen: set[int] = set()
        while cur is not None and cur.nid not in seen:
            seen.add(cur.nid)
            if cur.is_function:
                name = getattr(cur.node, "name", None)
                if name in self.functions:
                    return self.functions[name]
                return None
            if cur.parent_nid == -1:
                return None
            cur = self.info_of(cur.parent_nid)
        return None

    def parent_chain(self, nid: int) -> list[AstNodeInfo]:
        out: list[AstNodeInfo] = []
        cur = self.info_of(nid)
        seen: set[int] = set()
        while cur is not None and cur.nid not in seen:
            seen.add(cur.nid)
            out.append(cur)
            if cur.parent_nid == -1:
                break
            cur = self.info_of(cur.parent_nid)
        return out


# ---------------------------------------------------------------------------
# Builder — explicit stack walk (no host recursion depth concerns)
# ---------------------------------------------------------------------------


def build_ast_model(parsed: list[Any], main_file: str = "") -> AstModel:
    m = AstModel()
    m.main_file = main_file
    m.file_id(main_file)

    module = DebugScopeNode(
        scope_id=m._next_sid,
        kind=ScopeKind.MODULE,
        name="<module>",
        node_nid=0,
    )
    m._next_sid += 1
    m.scopes.append(module)
    m.module_scope = module

    funcdefs: list[Any] = []
    toplevel: list[Any] = []
    imports: list[Any] = []

    # -- iterative whole-tree registration + scope building ------------------
    # stack: (nodes, parent, scope, file)
    stack: list[tuple[list[Any], Any, DebugScopeNode, str]] = [
        (list(parsed), None, module, main_file)
    ]

    while stack:
        nodes, parent, scope, file = stack.pop()
        for node in nodes:
            if node is None:
                continue
            # A for-dict carries `body`; register it like any other construct
            if _is_for_dict(node):
                info = m._register(node, parent, scope, file)
                nid = info.nid
                if parent is None:
                    toplevel.append(node)
                inner = m._new_scope(ScopeKind.LOOP, f"for#{nid}", nid, scope)
                m.node_scope[nid] = inner.scope_id
                for s in statement_children_of(node):
                    _stack_for(stack, s, node, inner, file)
                for ch in _expression_children(node):
                    _stack_for(stack, ch, node, inner, file)
                continue

            info = m._register(node, parent, scope, file)
            nid = info.nid
            f = _child_file(node, file)

            if isinstance(node, FuncDef):
                funcdefs.append(node)
                if node.name == "main":
                    m.has_main = True
                fn_scope = m._new_scope(ScopeKind.FUNCTION, node.name, nid, scope)
                m.node_scope[nid] = fn_scope.scope_id
                if node.body:
                    stack.append((list(node.body), node, fn_scope, f))
                continue
            if isinstance(node, Import):
                imports.append(node)
                if getattr(node, "sub_ast", None):
                    stack.append(
                        (
                            list(node.sub_ast),
                            node,
                            scope,
                            getattr(node, "src_file", None) or f,
                        )
                    )
                continue
            if isinstance(node, ClassDef):
                cls_scope = m._new_scope(ScopeKind.CLASS, node.name, nid, scope)
                m.node_scope[nid] = cls_scope.scope_id
                stack.append(
                    (
                        statement_children_of(node) + _expression_children(node),
                        node,
                        cls_scope,
                        f,
                    )
                )
                continue

            if _scope_kind_for(node) in (
                ScopeKind.LOOP,
                ScopeKind.CONDITIONAL,
                ScopeKind.EXCEPTION,
            ):
                inner = m._new_scope(
                    _scope_kind_for(node), f"{type(node).__name__}#{nid}", nid, scope
                )
                m.node_scope[nid] = inner.scope_id
                stack.append(
                    (
                        statement_children_of(node) + _expression_children(node),
                        node,
                        inner,
                        f,
                    )
                )
                continue

            if parent is None:
                toplevel.append(node)
            stack.append(
                (
                    statement_children_of(node) + _expression_children(node),
                    node,
                    scope,
                    f,
                )
            )

    _linearize(m, funcdefs, toplevel, imports, main_file)
    return m


def _stack_for(stack, node, parent, scope, file):
    """Push a single node (and its subtree) onto the walker stack."""
    if node is None:
        return
    if isinstance(node, list):
        stack.append((node, parent, scope, file))
    else:
        stack.append(([node], parent, scope, file))


def _linearize(
    m: AstModel,
    funcdefs: list[Any],
    toplevel: list[Any],
    imports: list[Any],
    main_file: str,
) -> None:
    # Collect imported FuncDefs too
    all_funcs = list(funcdefs)
    for imp in imports:
        sub = getattr(imp, "sub_ast", None) or []
        for n in sub:
            if isinstance(n, FuncDef) and n.name not in {f.name for f in all_funcs}:
                all_funcs.append(n)

    for f in all_funcs:
        name = f.name
        fi = FunctionInfo(
            name=name,
            funcdef_nid=m.nid_of(f),
            rettype=getattr(f, "rettype", None),
            params=list(getattr(f, "params", {})),
            param_types=list(getattr(f, "params", {}).values()),
            span=node_span(f, main_file),
        )
        body: list[Any]
        if name == "main":
            body = list(toplevel) + list(f.body)
        else:
            body = list(f.body)
        steps = _collect_steps(m, name, body, main_file)
        fi.steps = steps
        m.functions[name] = fi
        m.steps_by_function[name] = steps

    if not m.has_main and toplevel:
        steps = _collect_steps(m, "main", toplevel, main_file)
        fi = FunctionInfo(
            name="main",
            funcdef_nid=-1,
            rettype="int",
            params=[],
            param_types=[],
            span=node_span(None, main_file),
        )
        fi.steps = steps
        m.functions["main"] = fi
        m.steps_by_function["main"] = steps


def _collect_steps(
    m: AstModel, function: str, body: list[Any], main_file: str
) -> list[StepNode]:
    """Iterative DFS over the statement tree in emission (pre)order so nested
    statements inside if/while/switch/try blocks also become step stops."""
    steps: list[StepNode] = []

    def consider(stmt: Any) -> None:
        nid = m.nid_of(stmt)
        if nid == -1:
            return
        info = m.info_of(nid)
        span = info.span if info else node_span(stmt, main_file)
        s = StepNode(nid=nid, node=stmt, function=function, index=len(steps), span=span)
        steps.append(s)
        m.steps_by_nid[nid] = s
        m.steps.append(s)

    stack: list[Any] = list(reversed(body))
    while stack:
        stmt = stack.pop()
        if stmt is None or isinstance(stmt, str):
            continue
        consider(stmt)
        kids = statement_children_of(stmt)
        if kids:
            stack.extend(reversed(kids))
    return steps
