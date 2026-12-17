"""Canonical semantics of decision DAGs as multi-valued decision diagrams.

To decide whether two filters accept the same packets, both are converted to
a canonical form over a shared :class:`Space`:

* Every distinct value expression that is compared against constants is a
  *term* (for example ``ether[12:2]``).
* The constants a term is compared with cut its value range into *classes*
  (intervals); every comparison is true on some classes and false on others.
* A filter is a reduced, ordered multi-valued decision diagram (MDD) over
  the terms. Equal functions get the same node id, so equivalence is ``==``.

Terms are treated as independent variables. Where they are not (``x`` and
``x & 1``), two equal filters can be reported as different, never the other
way round. Truncated packets are not modelled.
"""

from __future__ import annotations

import sys
from bisect import bisect_right
from collections.abc import Iterable

from .symbolic import (
    REJECT,
    Branch,
    Cmp,
    Const,
    Leaf,
    Node,
    evaluate_cmp,
    iter_nodes,
    loads_in,
    max_value,
)

FALSE = 0
TRUE = 1


class Space:
    """A shared universe of terms in which filters can be compared.

    Args:
        dags: Every decision DAG that will be converted with
            :meth:`from_dag`; their comparisons define the terms and classes.

    Example:
        >>> from bpf_decompile.pcap import compile_filter
        >>> from bpf_decompile.symbolic import symbolic_execute
        >>> a = symbolic_execute(compile_filter("ip or arp"))
        >>> b = symbolic_execute(compile_filter("arp or ip"))
        >>> space = Space([a, b])
        >>> space.from_dag(a) == space.from_dag(b)
        True
    """

    def __init__(self, dags: Iterable[Node]):
        boundaries: dict[object, set[int]] = {}
        for dag in dags:
            for node in iter_nodes(dag):
                term, constant = self._term(node.cond)
                cuts = boundaries.setdefault(term, set())
                if constant is None:
                    cuts.add(1)
                elif node.cond.op == "==":
                    cuts.update((constant, constant + 1))
                elif node.cond.op == ">":
                    cuts.add(constant + 1)
                else:
                    cuts.add(constant)
        self._level: dict[object, int] = {}
        self._starts: list[list[int]] = []
        for term, cuts in boundaries.items():
            top = 1 if isinstance(term, Cmp) else max_value(term)
            self._level[term] = len(self._starts)
            self._starts.append([0, *sorted(cut for cut in cuts if 0 < cut <= top)])
        self._nodes: list[tuple[int, tuple[int, ...]]] = [(-1, ()), (-1, ())]
        self._unique: dict[tuple[int, tuple[int, ...]], int] = {}
        self._apply_memo: dict[tuple[bool, int, int], int] = {}
        self._neg_memo: dict[int, int] = {}
        self._atom_memo: dict[Cmp, int] = {}

    @staticmethod
    def _term(cmp: Cmp) -> tuple[object, int | None]:
        """Split a comparison into its term and the constant it is compared to.

        Comparisons between two non-constant values are opaque boolean terms.
        """
        if isinstance(cmp.right, Const):
            return cmp.left, cmp.right.value
        return cmp, None

    def _make(self, level: int, children: tuple[int, ...]) -> int:
        first = children[0]
        if all(child == first for child in children):
            return first
        key = (level, children)
        node = self._unique.get(key)
        if node is None:
            node = self._unique[key] = len(self._nodes)
            self._nodes.append(key)
        return node

    def atom(self, cmp: Cmp) -> int:
        """Return the function that is true exactly when ``cmp`` holds."""
        cached = self._atom_memo.get(cmp)
        if cached is not None:
            return cached
        term, constant = self._term(cmp)
        level = self._level[term]
        starts = self._starts[level]
        if constant is None:
            children = tuple(int(start >= 1) for start in starts)
        else:
            children = tuple(int(evaluate_cmp(cmp.op, start, constant)) for start in starts)
        result = self._atom_memo[cmp] = self._make(level, children)
        return result

    def class_of(self, term: object, value: int) -> int:
        """Return the index of the class of ``term`` that contains ``value``."""
        return bisect_right(self._starts[self._level[term]], value) - 1

    def neg(self, f: int) -> int:
        """Return the complement of ``f``."""
        if f <= TRUE:
            return 1 - f
        cached = self._neg_memo.get(f)
        if cached is None:
            level, children = self._nodes[f]
            cached = self._make(level, tuple(self.neg(child) for child in children))
            self._neg_memo[f] = cached
            self._neg_memo[cached] = f
        return cached

    def _apply(self, is_and: bool, f: int, g: int) -> int:
        if f == g:
            return f
        absorbing, neutral = (FALSE, TRUE) if is_and else (TRUE, FALSE)
        if f == absorbing or g == absorbing:
            return absorbing
        if f == neutral:
            return g
        if g == neutral:
            return f
        if f > g:
            f, g = g, f
        key = (is_and, f, g)
        cached = self._apply_memo.get(key)
        if cached is not None:
            return cached
        f_level, f_children = self._nodes[f]
        g_level, g_children = self._nodes[g]
        level = min(f_level, g_level)
        if f_level != level:
            f_children = (f,) * len(g_children)
        if g_level != level:
            g_children = (g,) * len(f_children)
        children = tuple(
            self._apply(is_and, left, right)
            for left, right in zip(f_children, g_children, strict=True)
        )
        result = self._apply_memo[key] = self._make(level, children)
        return result

    def conj(self, *functions: int) -> int:
        """Return the conjunction of ``functions``."""
        result = TRUE
        for function in functions:
            result = self._apply(True, result, function)
        return result

    def disj(self, *functions: int) -> int:
        """Return the disjunction of ``functions``."""
        result = FALSE
        for function in functions:
            result = self._apply(False, result, function)
        return result

    def implies(self, f: int, g: int) -> bool:
        """Return whether every packet accepted by ``f`` is accepted by ``g``."""
        return self._apply(True, f, self.neg(g)) == FALSE

    def intersects(self, f: int, g: int) -> bool:
        """Return whether some packet is accepted by both ``f`` and ``g``."""
        return self._apply(True, f, g) != FALSE

    def prune(self, root: Node) -> Node:
        """Remove tests whose outcome is already decided on every path to them.

        ``ether[12:2] = 0x800`` cannot hold once ``ether[12:2] = 0x86dd``
        did, so the first test and everything only reachable through its
        true branch disappear. A program that can never accept collapses to
        ``REJECT`` this way.

        A decided test has had its value loaded earlier on the path, so
        removing it changes nothing for truncated packets. Where a test is
        dropped because both outcomes lead to the same node, its loads are
        kept as ``load >= 0`` guards.
        """
        relevant: dict[int, frozenset[int]] = {}
        order = list(iter_nodes(root))
        for node in reversed(order):
            below: set[int] = {self._level[self._term(node.cond)[0]]}
            for child in (node.true, node.false):
                if isinstance(child, Branch):
                    below |= relevant.get(id(child), frozenset())
            relevant[id(node)] = frozenset(below)
        # Children can be listed before a parent that reaches them by a
        # longer path; repeat until the sets are stable.
        changed = True
        while changed:
            changed = False
            for node in reversed(order):
                below = set(relevant[id(node)])
                for child in (node.true, node.false):
                    if isinstance(child, Branch):
                        below |= relevant[id(child)]
                if len(below) != len(relevant[id(node)]):
                    relevant[id(node)] = frozenset(below)
                    changed = True

        interned: dict[tuple, Branch] = {}
        memo: dict[tuple, Node] = {}

        def branch(cond: Cmp, true: Node, false: Node) -> Node:
            key = (cond, id(true), id(false))
            node = interned.get(key)
            if node is None:
                node = interned[key] = Branch(cond, true, false)
            return node

        def visit(node: Node, known: dict[int, frozenset[int]]) -> Node:
            if isinstance(node, Leaf):
                return node
            assert isinstance(node, Branch)
            needed = relevant[id(node)]
            known = {level: allowed for level, allowed in known.items() if level in needed}
            key = (id(node), tuple(sorted(known.items())))
            if key in memo:
                return memo[key]
            atom = self.atom(node.cond)
            level = self._level[self._term(node.cond)[0]]
            classes = range(len(self._starts[level]))
            if atom <= TRUE:
                # Always true or always false, e.g. a "load >= 0" guard. It
                # only matters for the load it performs.
                taken = node.true if atom == TRUE else node.false
                if level in known:
                    result = visit(taken, known)
                else:
                    seen = {**known, level: frozenset(classes)}
                    result = branch(node.cond, visit(node.true, seen), visit(node.false, seen))
                memo[key] = result
                return result
            truth = [bool(child) for child in self._nodes[atom][1]]
            allowed = known.get(level, frozenset(classes))
            when_true = frozenset(index for index in allowed if truth[index])
            when_false = allowed - when_true
            if not when_false:
                result = visit(node.true, known)
            elif not when_true:
                result = visit(node.false, known)
            else:
                true = visit(node.true, {**known, level: when_true})
                false = visit(node.false, {**known, level: when_false})
                if true is not false:
                    result = branch(node.cond, true, false)
                elif isinstance(true, Leaf) and not true.accept:
                    result = true
                elif level in known:
                    result = true  # the term was loaded by an earlier test
                else:
                    result = true
                    for load in {load for expr in node.cond.exprs() for load in loads_in(expr)}:
                        result = branch(Cmp(">=", load, Const(0)), result, REJECT)
            memo[key] = result
            return result

        old_limit = sys.getrecursionlimit()
        sys.setrecursionlimit(max(old_limit, 4 * len(order) + 1000))
        try:
            return visit(root, {})
        finally:
            sys.setrecursionlimit(old_limit)

    def witness(self, f: int) -> dict[int, int] | None:
        """Return one point accepted by ``f``, or ``None`` if there is none.

        A point maps term levels to class indexes; terms it does not
        mention may take any value (see :meth:`evaluate`).
        """
        if f == FALSE:
            return None
        point: dict[int, int] = {}
        while f != TRUE:
            level, children = self._nodes[f]
            index = next(i for i, child in enumerate(children) if child != FALSE)
            point[level] = index
            f = children[index]
        return point

    def evaluate(self, f: int, point: dict[int, int]) -> bool:
        """Evaluate ``f`` at a point; unmentioned terms are in their first class."""
        while f > TRUE:
            level, children = self._nodes[f]
            f = children[point.get(level, 0)]
        return f == TRUE

    def from_dag(self, root: Node) -> int:
        """Convert a decision DAG (known to this space) to its canonical function."""
        memo: dict[int, int] = {}
        order = list(iter_nodes(root))
        # Children are always discovered after their parents, but a child can
        # be shared; resolve nodes iteratively until all are known.
        pending = order[::-1]

        def value(node: Node) -> int | None:
            if isinstance(node, Leaf):
                return TRUE if node.accept else FALSE
            return memo.get(id(node))

        while pending:
            remaining: list[Branch] = []
            for node in pending:
                true, false = value(node.true), value(node.false)
                if true is None or false is None:
                    remaining.append(node)
                    continue
                cond = self.atom(node.cond)
                memo[id(node)] = self.disj(self.conj(cond, true), self.conj(self.neg(cond), false))
            pending = remaining
        result = value(root)
        assert result is not None
        return result
