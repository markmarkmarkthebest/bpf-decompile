from bpf_decompile.boolexpr import (
    FALSE,
    TRUE,
    And,
    Atom,
    Not,
    Or,
    atoms,
    conj,
    disj,
    negate,
    structure,
)
from bpf_decompile.symbolic import ACCEPT, REJECT, Branch, Cmp, Const, Load

FIELD = Load(Const(12), 2)


def cmp(name: int) -> Cmp:
    """A distinct, unrelated comparison per name."""
    return Cmp("==", Load(Const(name), 1), Const(1))


A, B, C, D = (cmp(n) for n in range(4))
a, b, c, d = (Atom(x) for x in (A, B, C, D))


def test_constructors_simplify():
    assert conj(a, TRUE, b) == And((a, b))
    assert conj(a, FALSE) == FALSE
    assert conj() == TRUE
    assert conj(a) == a
    assert conj(a, And((b, c)), a) == And((a, b, c))
    assert disj(a, FALSE, b) == Or((a, b))
    assert disj(a, TRUE) == TRUE
    assert disj() == FALSE
    assert disj(Or((a, b)), b, c) == Or((a, b, c))
    assert negate(negate(a)) == a
    assert negate(TRUE) == FALSE
    assert negate(FALSE) == TRUE


def test_atoms_in_order_without_duplicates():
    assert atoms(Or((And((b, Not(a))), a, c))) == [b, a, c]
    assert atoms(TRUE) == []


def test_leaves():
    assert structure(ACCEPT) == TRUE
    assert structure(REJECT) == FALSE


def test_single_test_and_negation():
    assert structure(Branch(A, ACCEPT, REJECT)) == a
    assert structure(Branch(A, REJECT, ACCEPT)) == Not(a)


def test_and_chain():
    node = Branch(A, Branch(B, Branch(C, ACCEPT, REJECT), REJECT), REJECT)
    assert structure(node) == And((a, b, c))


def test_or_chain():
    node = Branch(A, ACCEPT, Branch(B, ACCEPT, Branch(C, ACCEPT, REJECT)))
    assert structure(node) == Or((a, b, c))


def test_and_not():
    assert structure(Branch(A, Branch(B, REJECT, ACCEPT), REJECT)) == And((a, Not(b)))


def test_or_not():
    assert structure(Branch(A, ACCEPT, Branch(B, REJECT, ACCEPT))) == Or((a, Not(b)))


def test_or_inside_and_needs_the_unmerged_child():
    # (a or b) and c: b's node must not be merged with c before a sees it.
    c_node = Branch(C, ACCEPT, REJECT)
    node = Branch(A, c_node, Branch(B, c_node, REJECT))
    assert structure(node) == And((Or((a, b)), c))


def test_and_of_ors():
    d_node = Branch(D, ACCEPT, REJECT)
    c_node = Branch(C, ACCEPT, d_node)
    node = Branch(A, c_node, Branch(B, c_node, REJECT))
    assert structure(node) == And((Or((a, b)), Or((c, d))))


def test_or_of_ands():
    second = Branch(C, Branch(D, ACCEPT, REJECT), REJECT)
    node = Branch(A, Branch(B, ACCEPT, second), second)
    assert structure(node) == Or((And((a, b)), And((c, d))))


def test_irreducible_shape_becomes_if_then_else():
    node = Branch(A, Branch(B, ACCEPT, REJECT), Branch(C, ACCEPT, REJECT))
    assert structure(node) == Or((And((a, b)), And((Not(a), c))))


def test_dispatch_on_one_field_drops_the_redundant_negation():
    # if type == 1: b   elif type == 2: c   else: reject
    one, two = Cmp("==", FIELD, Const(1)), Cmp("==", FIELD, Const(2))
    node = Branch(one, Branch(B, ACCEPT, REJECT), Branch(two, Branch(C, ACCEPT, REJECT), REJECT))
    assert structure(node) == Or((And((Atom(one), b)), And((Atom(two), c))))


def test_dispatch_keeps_the_negation_when_constants_match():
    one = Cmp("==", FIELD, Const(1))
    greater = Cmp(">", FIELD, Const(0))
    node = Branch(
        one, Branch(B, ACCEPT, REJECT), Branch(greater, Branch(C, ACCEPT, REJECT), REJECT)
    )
    assert structure(node) == Or((And((Atom(one), b)), And((Not(Atom(one)), Atom(greater), c))))
