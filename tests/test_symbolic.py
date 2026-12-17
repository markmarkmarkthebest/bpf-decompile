import pytest

from bpf_decompile import UnsupportedProgramError, parse
from bpf_decompile.symbolic import (
    ACCEPT,
    REJECT,
    BinOp,
    Branch,
    Cmp,
    Const,
    Len,
    Load,
    binop,
    iter_nodes,
    liveness,
    loads_in,
    max_value,
    symbolic_execute,
)


def dag(text: str):
    return symbolic_execute(parse(text, "asm"))


ETHERTYPE = Load(Const(12), 2)


def test_constant_programs():
    assert dag("ret #1") is ACCEPT
    assert dag("ret #0") is REJECT
    assert dag("ld #3\nret") is ACCEPT
    assert dag("ld #0\nret") is REJECT


def test_single_comparison():
    node = dag("ldh [12]\njeq #0x800 jt 2 jf 3\nret #1\nret #0")
    assert isinstance(node, Branch)
    assert node.cond == Cmp("==", ETHERTYPE, Const(0x800))
    assert node.true is ACCEPT
    assert node.false is REJECT


@pytest.mark.parametrize(("jump", "op"), [("jgt", ">"), ("jge", ">=")])
def test_ordering_comparisons(jump, op):
    node = dag(f"ld #pktlen\n{jump} #100 jt 2 jf 3\nret #1\nret #0")
    assert node.cond == Cmp(op, Len(), Const(100))


def test_jset_is_a_masked_equality_with_swapped_branches():
    node = dag("ldb [0]\njset #0x1 jt 2 jf 3\nret #1\nret #0")
    assert node.cond == Cmp("==", BinOp("&", Load(Const(0), 1), Const(1)), Const(0))
    assert node.true is REJECT
    assert node.false is ACCEPT


def test_register_comparison():
    node = dag("ldb [0]\ntax\nldb [1]\njeq x jt 4 jf 5\nret #1\nret #0")
    assert node.cond == Cmp("==", Load(Const(1), 1), Load(Const(0), 1))


def test_indexed_load_through_msh():
    node = dag("ldxb 4*([14]&0xf)\nldh [x + 16]\njeq #80 jt 3 jf 4\nret #1\nret #0")
    header_len = BinOp("<<", BinOp("&", Load(Const(14), 1), Const(0xF)), Const(2))
    assert node.cond.left == Load(BinOp("+", header_len, Const(16)), 2)


def test_msh_equals_explicit_arithmetic():
    explicit = dag(
        "ldb [14]\nand #0xf\nlsh #2\ntax\nldh [x + 16]\njeq #80 jt 6 jf 7\nret #1\nret #0"
    )
    msh = dag("ldxb 4*([14]&0xf)\nldh [x + 16]\njeq #80 jt 3 jf 4\nret #1\nret #0")
    assert explicit.cond == msh.cond


def test_scratch_memory_is_resolved():
    node = dag(
        "ldh [16]\nst M[1]\nldb [14]\ntax\nld M[1]\nsub x\njgt #40 jt 7 jf 8\nret #1\nret #0"
    )
    assert node.cond == Cmp(">", BinOp("-", Load(Const(16), 2), Load(Const(14), 1)), Const(40))


def test_constant_conditions_are_folded():
    assert dag("ld #5\njeq #5 jt 2 jf 3\nret #1\nret #0") is ACCEPT
    assert dag("ld #5\njgt #5 jt 2 jf 3\nret #1\nret #0") is REJECT


def test_ret_a_tests_for_non_zero():
    node = dag("ldb [0]\nret")
    assert node.cond == Cmp("==", Load(Const(0), 1), Const(0))
    assert node.true is REJECT
    assert node.false is ACCEPT


def test_untested_load_is_kept_as_a_guard():
    # The program rejects packets shorter than 101 bytes; that must survive.
    node = dag("ldb [100]\nret #1")
    assert node.cond == Cmp(">=", Load(Const(100), 1), Const(0))
    assert node.true is ACCEPT
    assert node.false is REJECT
    # No guard is needed on the rejecting side or once the load was tested.
    assert dag("ldb [100]\nret #0") is REJECT
    tested = dag("ldb [100]\njeq #1 jt 2 jf 3\nret #1\nret #0")
    assert tested.true is ACCEPT


def test_shared_tails_are_shared_nodes():
    # (ip or arp) and byte 30 == 1: both ethertype branches reach one node.
    node = dag(
        "ldh [12]\njeq #0x800 jt 3 jf 2\njeq #0x806 jt 3 jf 6\n"
        "ldb [30]\njeq #1 jt 5 jf 6\nret #1\nret #0"
    )
    assert node.true is node.false.true
    assert len(list(iter_nodes(node))) == 3


def test_dead_registers_do_not_split_states():
    # A differs on the two paths into instruction 4 but is reloaded there.
    node = dag(
        "ldh [12]\njeq #0x800 jt 2 jf 3\nld #1\nja 4\nldb [30]\njeq #1 jt 6 jf 7\nret #1\nret #0"
    )
    # Both ethertype branches reach the same state, so the ethertype test
    # decides nothing: only its load survives, as a guard before the tail.
    assert node.cond == Cmp(">=", ETHERTYPE, Const(0))
    assert node.false is REJECT
    assert node.true.cond == Cmp("==", Load(Const(30), 1), Const(1))
    assert len(list(iter_nodes(node))) == 2


def test_identical_branches_collapse():
    assert dag("ldb [0]\njeq #1 jt 2 jf 2\nret #0") is REJECT


def test_liveness():
    program = parse("ldb [0]\ntax\nldb [1]\njeq x jt 4 jf 5\nret #1\nret #0", "asm")
    live = liveness(program)
    assert live[0] == frozenset()
    assert live[2] == frozenset({"X"})
    assert live[3] == frozenset({"A", "X"})
    assert live[4] == frozenset()


def test_ancillary_loads_are_unsupported():
    with pytest.raises(UnsupportedProgramError, match="ancillary"):
        dag("ld [-4096]\nret")
    with pytest.raises(UnsupportedProgramError, match="ancillary"):
        dag("ldxb 4*([0xfffff000]&0xf)\ntxa\nret")


def test_binop_normalization():
    x = Load(Const(0), 1)
    assert binop("+", Const(2), Const(3)) == Const(5)
    assert binop("+", Const(2), x) == BinOp("+", x, Const(2))
    assert binop("+", binop("+", x, Const(2)), Const(3)) == BinOp("+", x, Const(5))
    assert binop("&", binop("&", x, Const(0xF0)), Const(0x3C)) == BinOp("&", x, Const(0x30))
    assert binop("+", x, Const(0)) == x
    assert binop("*", x, Const(1)) == x
    assert binop("-", Const(1), x) == BinOp("-", Const(1), x)
    assert binop("/", Const(1), Const(0)) == BinOp("/", Const(1), Const(0))


def test_loads_in_and_max_value():
    inner = Load(Const(14), 1)
    outer = Load(BinOp("+", inner, Const(2)), 2)
    assert list(loads_in(BinOp("&", outer, Const(1)))) == [outer, inner]
    assert max_value(inner) == 0xFF
    assert max_value(outer) == 0xFFFF
    assert max_value(BinOp("&", outer, Const(0x1FFF))) == 0x1FFF
    assert max_value(BinOp(">>", outer, Const(8))) == 0xFF
    assert max_value(BinOp("%", outer, Const(10))) == 9
    assert max_value(BinOp("+", outer, Const(1))) == 0xFFFFFFFF
    assert max_value(Len()) == 0xFFFFFFFF
