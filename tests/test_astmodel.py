import pytest

from cpyte import Lexer, parse_file

from cpdb.astmodel import build_ast_model
from cpdb.traverse import TraversalEngine, StopReason

from tests.programs import FIB_SRC, LOOPS_SRC

FIB_FILE = "/prog/fib.cpy"
LOOPS_FILE = "/prog/loops.cpy"


def model_for(src: str, file: str):
    toks = Lexer(src).get_tokens()
    parsed, _ = parse_file(toks)
    return build_ast_model(parsed, file)


@pytest.fixture(scope="module")
def fib():
    return model_for(FIB_SRC, FIB_FILE)


@pytest.fixture(scope="module")
def loops():
    return model_for(LOOPS_SRC, LOOPS_FILE)


def test_functions(fib):
    assert set(fib.functions) == {"fib", "main"}


def test_fib_step_order(fib):
    kinds = [type(s.node).__name__ for s in fib.functions["fib"].steps]
    assert kinds == ["If", "Return", "Assign", "Assign", "Return"]


def test_step_spans(fib):
    first = fib.functions["fib"].steps[0]
    assert first.span.file == FIB_FILE
    assert first.span.line == 2
    assert first.span.col == 5


def test_scopes(fib):
    r = fib.functions["fib"].steps[0]
    path = [s.kind.value for s in fib.scope_of_nid(r.nid).path()]
    assert path == ["module", "function", "conditional"]
    st = fib.scope_of_nid(fib.functions["fib"].steps[1].nid)
    assert st.kind.value == "conditional"


def test_deep_steps_registered(fib):
    # nested statement (return n inside if) is a step with a parent chain
    ret = fib.functions["fib"].steps[1]
    chain = fib.parent_chain(ret.nid)
    kinds = [i.kind for i in chain]
    assert "If" in kinds and "FuncDef" in kinds


def test_loops_includes_nested_and_fordict(loops):
    kinds = [type(s.node).__name__ for s in loops.functions["main"].steps]
    assert "While" in kinds and "If" in kinds and "dict" in kinds


def test_enclosing_function(loops):
    fn = loops.functions["factorial"]
    w = fn.steps[1]
    assert loops.enclosing_function(w.nid).name == "factorial"


def test_step_over_if(fib):
    eng = TraversalEngine(fib)
    fibfn = fib.functions["fib"]
    if_nid = fibfn.steps[0].nid
    a_nid = fibfn.steps[2].nid
    t = eng.step_over(if_nid)
    assert [(c.function, c.nid) for c in t.candidates] == [("fib", a_nid)]


def test_step_over_in_loop_candidates(loops):
    eng = TraversalEngine(loops)
    main_steps = loops.functions["main"].steps
    if_nid = next(s.nid for s in main_steps if type(s.node).__name__ == "If")
    while_nid = next(s.nid for s in main_steps if type(s.node).__name__ == "While")
    t = eng.step_over(if_nid)
    assert any(c.nid == while_nid for c in t.candidates)


def test_step_into_call(fib):
    eng = TraversalEngine(fib)
    fibfn = fib.functions["fib"]
    a_nid = fibfn.steps[2].nid
    t = eng.step_into(a_nid)
    assert t.candidates[0].function == "fib"
    assert t.candidates[0].nid == fib.functions["fib"].funcdef_nid


def test_step_over_return_terminates(fib):
    eng = TraversalEngine(fib)
    fibfn = fib.functions["fib"]
    ret_n = fibfn.steps[1]
    ret_ab = fibfn.steps[4]
    t = eng.step_over(ret_n.nid)
    assert len(t.candidates) == 2
    assert sorted(c.nid for c in t.candidates) == sorted(
        [fibfn.steps[3].nid, ret_ab.nid]
    )


def test_on_stop_state(fib):
    eng = TraversalEngine(fib)
    if_nid = fib.functions["fib"].steps[0].nid
    st = eng.on_stop(if_nid, "", StopReason.STEP)
    assert st.function == "fib"
    assert [f.kind for f in st.stack] == ["If", "FuncDef"]
    assert [s.kind.value for s in st.scope_path] == [
        "module",
        "function",
        "conditional",
    ]
