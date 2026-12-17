"""Boolean expressions and the structuring of decision DAGs into them.

:func:`structure` rebuilds short-circuit ``and`` / ``or`` / ``not`` from a
decision DAG while preserving the order in which conditions are tested, so
that compiling the result again performs the same packet loads on every path.
"""

from __future__ import annotations

from dataclasses import dataclass

from .symbolic import ACCEPT, REJECT, Branch, Cmp, Const, Leaf, Node, cached_hash


class BoolExpr:
    """Base class of boolean filter expressions."""

    __slots__ = ()


@dataclass(frozen=True)
class Atom(BoolExpr):
    """A leaf of a boolean expression.

    ``value`` is a :class:`~bpf_decompile.symbolic.Cmp` for raw comparisons,
    or a ``str`` holding an already rendered pcap primitive.
    """

    __hash__ = cached_hash

    value: Cmp | str


@dataclass(frozen=True)
class Not(BoolExpr):
    """Logical negation."""

    __hash__ = cached_hash

    operand: BoolExpr


@dataclass(frozen=True)
class And(BoolExpr):
    """Short-circuit conjunction of two or more operands."""

    __hash__ = cached_hash

    operands: tuple[BoolExpr, ...]


@dataclass(frozen=True)
class Or(BoolExpr):
    """Short-circuit disjunction of two or more operands."""

    __hash__ = cached_hash

    operands: tuple[BoolExpr, ...]


@dataclass(frozen=True)
class Bool(BoolExpr):
    """A constant: accept everything (``True``) or nothing (``False``)."""

    __hash__ = cached_hash

    value: bool


TRUE = Bool(True)
FALSE = Bool(False)


def negate(expr: BoolExpr) -> BoolExpr:
    """Return ``not expr``, removing double negations."""
    if isinstance(expr, Not):
        return expr.operand
    if isinstance(expr, Bool):
        return FALSE if expr.value else TRUE
    return Not(expr)


def conj(*operands: BoolExpr) -> BoolExpr:
    """Return the conjunction of ``operands``, flattened and simplified."""
    flat: dict[BoolExpr, None] = {}  # insertion-ordered set
    for operand in operands:
        if operand is FALSE:
            return FALSE
        if operand is TRUE:
            continue
        if isinstance(operand, Bool):
            if operand.value == FALSE.value:
                return FALSE
            continue
        for item in operand.operands if isinstance(operand, And) else (operand,):
            flat[item] = None
    if not flat:
        return TRUE
    return next(iter(flat)) if len(flat) == 1 else And(tuple(flat))


def disj(*operands: BoolExpr) -> BoolExpr:
    """Return the disjunction of ``operands``, flattened and simplified."""
    flat: dict[BoolExpr, None] = {}  # insertion-ordered set
    for operand in operands:
        if operand is TRUE:
            return TRUE
        if operand is FALSE:
            continue
        if isinstance(operand, Bool):
            if operand.value == TRUE.value:
                return TRUE
            continue
        for item in operand.operands if isinstance(operand, Or) else (operand,):
            flat[item] = None
    if not flat:
        return FALSE
    return next(iter(flat)) if len(flat) == 1 else Or(tuple(flat))


def atoms(expr: BoolExpr) -> list[Atom]:
    """Return the distinct atoms of ``expr`` in order of appearance."""
    found: list[Atom] = []

    def walk(node: BoolExpr) -> None:
        if isinstance(node, Atom):
            if node not in found:
                found.append(node)
        elif isinstance(node, Not):
            walk(node.operand)
        elif isinstance(node, (And, Or)):
            for operand in node.operands:
                walk(operand)

    walk(expr)
    return found


# --------------------------------------------------------------------------
# Structuring
# --------------------------------------------------------------------------

_Form = tuple[BoolExpr, Node, Node]


def structure(root: Node) -> BoolExpr:
    """Convert a decision DAG into an equivalent boolean expression.

    Each node is a triple ``(cond, true, false)``. A node is merged with a
    child when both share a successor::

        (c, T, (c2, T, F2))  ->  (c or c2,      T,  F2)
        (c, T, (c2, T2, T))  ->  (c or not c2,  T,  T2)
        (c, (c2, T2, F), F)  ->  (c and c2,     T2, F)
        (c, (c2, F, T2), F)  ->  (c and not c2, T2, F)

    which is how short-circuit operators compile. Anything left over becomes
    ``(c and T) or (not c and F)``.
    """
    forms_memo: dict[int, list[_Form]] = {}
    expr_memo: dict[int, BoolExpr] = {}

    def forms(node: Node) -> list[_Form]:
        if isinstance(node, Leaf):
            return []
        cached = forms_memo.get(id(node))
        if cached is not None:
            return cached
        assert isinstance(node, Branch)
        current: _Form = (Atom(node.cond), node.true, node.false)
        result = [current]
        while True:
            merged = _merge(current, forms)
            if merged is None:
                break
            current = merged
            result.append(current)
        forms_memo[id(node)] = result
        return result

    def expr(node: Node) -> BoolExpr:
        if node is ACCEPT:
            return TRUE
        if node is REJECT:
            return FALSE
        cached = expr_memo.get(id(node))
        if cached is None:
            cond, true, false = forms(node)[-1]
            cached = expr_memo[id(node)] = _ite(cond, expr(true), expr(false))
        return cached

    return expr(root)


def _merge(form: _Form, forms) -> _Form | None:
    cond, true, false = form
    for cond2, true2, false2 in forms(false):
        if true2 is true:
            return (disj(cond, cond2), true, false2)
        if false2 is true:
            return (disj(cond, negate(cond2)), true, true2)
    for cond2, true2, false2 in forms(true):
        if false2 is false:
            return (conj(cond, cond2), true2, false)
        if true2 is false:
            return (conj(cond, negate(cond2)), false2, false)
    return None


def _ite(cond: BoolExpr, then: BoolExpr, otherwise: BoolExpr) -> BoolExpr:
    if then == otherwise:
        return then
    if then == TRUE:
        return disj(cond, otherwise)
    if then == FALSE:
        return conj(negate(cond), otherwise)
    if otherwise == FALSE:
        return conj(cond, then)
    if otherwise == TRUE:
        return disj(negate(cond), then)
    if _excludes(otherwise, cond):
        return disj(conj(cond, then), otherwise)
    return disj(conj(cond, then), conj(negate(cond), otherwise))


def _equality(expr: BoolExpr):
    """Return ``(term, constant)`` if ``expr`` is the atom ``term == constant``."""
    if isinstance(expr, Atom) and isinstance(expr.value, Cmp):
        cmp = expr.value
        if cmp.op == "==" and isinstance(cmp.right, Const):
            return cmp.left, cmp.right.value
    return None


def _excludes(expr: BoolExpr, cond: BoolExpr) -> bool:
    """Return whether ``expr`` being true implies ``cond`` is false.

    Recognizes the common dispatch shape where ``cond`` is ``t == k1`` and
    ``expr`` starts by testing ``t == k2`` with a different constant.
    """
    target = _equality(cond)
    if target is None:
        return False
    if isinstance(expr, And):
        return _excludes(expr.operands[0], cond)
    if isinstance(expr, Or):
        return all(_excludes(operand, cond) for operand in expr.operands)
    other = _equality(expr)
    return other is not None and other[0] == target[0] and other[1] != target[1]
