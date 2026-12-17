"""Lifting a decision DAG to high-level pcap primitives.

The lifter works semantically rather than by matching bytecode patterns,
because libpcap's optimizer reshapes programs too freely for patterns to
survive (``udp and not port 53`` shares nothing structurally with ``udp``
or ``port 53`` once optimized).

1. :mod:`bpf_decompile.candidates` proposes primitives from the constants in
   the program.
2. libpcap compiles each one; program and candidates are converted to
   canonical functions in one :class:`~bpf_decompile.mdd.Space`.
3. :class:`_Synthesizer` searches for a boolean combination of candidates
   that is equal to the program.

The search solves "find ``E`` with ``lower <= E <= upper``" (everything
between the two functions is acceptable). It starts with both bounds equal
to the program and relaxes them:

* a literal that contains ``lower`` can be and-ed: ``E = lit and E'`` where
  ``E'`` only has to be right inside ``lit``;
* a literal contained in ``upper`` can be or-ed: ``E = lit or E'`` where
  ``E'`` only has to cover what ``lit`` does not;
* what is left is covered point by point with conjunctions of literals
  (``(a and b) or (c and d)``), or dually with disjunctions
  (``(a or b) and (c or d)``). This last step is complete: if it fails, no
  combination of the candidates equals the program.

Both relaxations never lose a solution, so they are applied greedily and the
redundant literals are dropped afterwards. Where several routes succeed, the
expression with the lowest :func:`weight` wins.
"""

from __future__ import annotations

from dataclasses import dataclass

from .boolexpr import FALSE, TRUE, And, Atom, BoolExpr, Not, Or, atoms, conj, disj, negate
from .candidates import ACCESSOR, PRIMITIVE, Candidate, generate
from .errors import BpfDecompileError
from .linktypes import LinkType
from .mdd import FALSE as F_FALSE
from .mdd import TRUE as F_TRUE
from .mdd import Space
from .pcap import compile_filter
from .symbolic import Node, symbolic_execute


@dataclass(frozen=True)
class _Literal:
    """A building block of the search: an expression and its function.

    Attributes:
        expr: A candidate, a negated candidate, or a conjunction of them.
        function: Canonical function of ``expr``.
        cost: Ordering key; the literal we would rather keep comes first.
    """

    expr: BoolExpr
    function: int
    cost: tuple


#: A solution: expression, its function, and a reserved counter.
_Solution = tuple[BoolExpr, int, int]


@dataclass(frozen=True)
class Lifted:
    """Result of :func:`lift`.

    Attributes:
        expr: The lifted expression; its atoms hold pcap fragments.
        levels: For each fragment used, its candidate level
            (:data:`~bpf_decompile.candidates.PRIMITIVE` and so on).
    """

    expr: BoolExpr
    levels: dict[str, int]


def weight(expr: BoolExpr) -> float:
    """Score how hard an expression is to read; lower is better.

    Every atom counts 1, negations and nesting add a little.
    """
    if isinstance(expr, Atom):
        return 1.0
    if isinstance(expr, Not):
        return 0.5 + weight(expr.operand)
    if isinstance(expr, (And, Or)):
        return 0.25 + sum(weight(operand) for operand in expr.operands)
    return 0.0


def _is_flat(expr: BoolExpr) -> bool:
    """Return whether ``expr`` is a literal or one and/or of literals."""
    operands = expr.operands if isinstance(expr, (And, Or)) else (expr,)
    return all(
        isinstance(operand.operand if isinstance(operand, Not) else operand, Atom)
        for operand in operands
    )


def _substitute(expr: BoolExpr, old: BoolExpr, new: BoolExpr) -> BoolExpr:
    """Replace every occurrence of the atom ``old`` in ``expr`` by ``new``."""
    if expr == old:
        return new
    if isinstance(expr, Not):
        return negate(_substitute(expr.operand, old, new))
    if isinstance(expr, And):
        return conj(*(_substitute(operand, old, new) for operand in expr.operands))
    if isinstance(expr, Or):
        return disj(*(_substitute(operand, old, new) for operand in expr.operands))
    return expr


def lift(dag: Node, linktype: LinkType, max_level: int = PRIMITIVE) -> Lifted | None:
    """Express a decision DAG with pcap primitives.

    Args:
        dag: Decision DAG of the program.
        linktype: Link-layer type the program was compiled for.
        max_level: Highest candidate level allowed in the result.

    Returns:
        The lifted expression, or ``None`` when no combination of the
        allowed candidates is equivalent to the program.
    """
    compiled: list[tuple[Candidate, Node]] = []
    for candidate in generate(dag, linktype):
        if candidate.level > max_level:
            continue
        try:
            program = compile_filter(candidate.text, linktype.dlt)
            compiled.append((candidate, symbolic_execute(program)))
        except BpfDecompileError:
            continue  # not valid for this link type, or not analysable
    space = Space([dag, *(candidate_dag for _, candidate_dag in compiled)])
    target = space.from_dag(dag)

    literals: dict[int, _Literal] = {}
    levels: dict[str, int] = {}
    for candidate, candidate_dag in compiled:
        levels[candidate.text] = candidate.level
        function = space.from_dag(candidate_dag)
        atom = Atom(candidate.text)
        variants = [(atom, function, False)]
        if candidate.level != ACCESSOR:
            # Accessor candidates are proposed in both polarities already;
            # "not tcp[13] = 2" also matches non-TCP packets, which is
            # rarely what a filter means.
            variants.append((negate(atom), space.neg(function), True))
        for expr, value, negated in variants:
            if value in (F_TRUE, F_FALSE):
                continue
            cost = (candidate.level, int(negated) * 2, *candidate.sort_key[1:])
            current = literals.get(value)
            if current is None or cost < current.cost:
                literals[value] = _Literal(expr, value, cost)

    ordered = sorted(literals.values(), key=lambda literal: literal.cost)
    result = _Synthesizer(space, ordered).solve(target, target)
    return None if result is None else Lifted(result, levels)


#: Largest number of conjunctions (or clauses) a covering may produce.
_MAX_TERMS = 96


def _by_cost(literal: _Literal) -> tuple:
    """Preference order: named before raw, positive before negated."""
    return literal.cost


def _by_dual_cost(literal: _Literal) -> tuple:
    """Preference order for expressions that will be negated."""
    cost = literal.cost
    return (cost[0], -cost[1], *cost[2:])


class _Synthesizer:
    """Searches boolean combinations of literals within function bounds."""

    def __init__(self, space: Space, literals: list[_Literal]):
        self.space = space
        self.literals = literals
        self.dual_literals = sorted(literals, key=_by_dual_cost)
        self.plain = [literal for literal in literals if isinstance(literal.expr, Atom)]
        self.by_text = {literal.expr.value: literal for literal in self.plain}
        self.by_function = {literal.function: literal for literal in literals}
        self._wider_memo: dict[int, list[_Literal]] = {}
        self.memo: dict[tuple[int, int], _Solution | None] = {}

    def solve(self, lower: int, upper: int) -> BoolExpr | None:
        """Return an expression ``E`` with ``lower <= E <= upper``, if found."""
        found = self._solve(lower, upper, 0)
        return None if found is None else self._polish(found[0], lower, upper)

    def _function(self, expr: BoolExpr) -> int:
        """Return the canonical function of an expression over known atoms."""
        if isinstance(expr, Atom):
            return self.by_text[expr.value].function
        if isinstance(expr, Not):
            return self.space.neg(self._function(expr.operand))
        if isinstance(expr, And):
            return self.space.conj(*(self._function(operand) for operand in expr.operands))
        if isinstance(expr, Or):
            return self.space.disj(*(self._function(operand) for operand in expr.operands))
        return F_TRUE if expr == TRUE else F_FALSE

    def _polish(self, expr: BoolExpr, lower: int, upper: int) -> BoolExpr:
        """Replace atoms by preferred related ones where the result stays valid.

        The search favours whatever makes its conjunctions large, which can
        leave ``ip src net X`` where plain ``src net X`` is just as right.
        """
        space = self.space
        used = sorted(
            (self.by_text[atom.value] for atom in atoms(expr)), key=_by_cost, reverse=True
        )
        for literal in used:
            for better in self.plain:
                if better.cost >= literal.cost:
                    break
                if not (
                    space.implies(literal.function, better.function)
                    or space.implies(better.function, literal.function)
                ):
                    continue
                candidate = _substitute(expr, literal.expr, better.expr)
                function = self._function(candidate)
                if space.implies(lower, function) and space.implies(function, upper):
                    expr = candidate
                    break
        return expr

    def _solve(self, lower: int, upper: int, depth: int) -> _Solution | None:
        if upper == F_TRUE:
            return TRUE, F_TRUE, 0
        if lower == F_FALSE:
            return FALSE, F_FALSE, 0
        key = (lower, upper)
        if key not in self.memo:
            self.memo[key] = None  # guards against re-entrant searches
            self.memo[key] = self._search(lower, upper, depth)
        return self.memo[key]

    def _search(self, lower: int, upper: int, depth: int) -> _Solution | None:
        space = self.space
        containing = [lit for lit in self.literals if space.implies(lower, lit.function)]
        for literal in containing:
            if space.implies(literal.function, upper):
                return literal.expr, literal.function, 0

        options: list[_Solution] = []
        # Conjunctive step: and every literal that contains `lower` and
        # removes something outside `upper`.
        useful = [lit for lit in containing if not space.implies(space.neg(lit.function), upper)]
        if useful:
            product = space.conj(*(lit.function for lit in useful))
            relaxed = space.disj(upper, space.neg(product))
            rest = self._rest(lower, relaxed, depth)
            if rest is not None:
                found = self._minimize(useful, rest, upper, conjunction=True)
                if _is_flat(found[0]):
                    return found  # "a and b and not c"
                options.append(found)
        direct = self._rest(lower, upper, depth)
        if direct is not None:
            options.append(direct)
        return min(options, key=lambda option: weight(option[0]), default=None)

    def _rest(self, lower: int, upper: int, depth: int) -> _Solution | None:
        """Solve without the conjunctive step; the lightest result wins."""
        if upper == F_TRUE:
            return TRUE, F_TRUE, 0
        covered = self._cover(lower, upper, depth)
        if covered is not None and _is_flat(covered[0]):
            return covered  # "a or b or c": nothing simpler to find
        options = [
            found
            for found in (covered, self._implicants(lower, upper), self._implicates(lower, upper))
            if found is not None
        ]
        return min(options, key=lambda option: weight(option[0]), default=None)

    def _cover(self, lower: int, upper: int, depth: int) -> _Solution | None:
        """Disjunctive step: or every literal that fits inside ``upper``."""
        space = self.space
        if upper == F_TRUE:
            return TRUE, F_TRUE, 0
        inside = [
            lit
            for lit in self.literals
            if space.implies(lit.function, upper) and space.intersects(lit.function, lower)
        ]
        if inside:
            union = space.disj(*(lit.function for lit in inside))
            rest = self._solve(space.conj(lower, space.neg(union)), upper, depth)
            if rest is not None:
                return self._minimize(inside, rest, lower, conjunction=False)
        return None

    def _implicants(self, lower: int, upper: int, dual: bool = False) -> _Solution | None:
        """Cover ``lower`` with conjunctions of literals: ``(a and b) or (c and d)``.

        Take a point of ``lower`` that is not covered yet. The conjunction
        of every literal true at that point is the smallest set the
        literals can tell apart from the rest; if even that is not inside
        ``upper``, no combination of literals solves the problem. Otherwise
        literals are added in order of preference until the conjunction
        fits inside ``upper``, and the process repeats with what is left.

        With ``dual`` the result is going to be negated, so negated literals
        are the preferred ones. Gives up beyond ``_MAX_TERMS`` conjunctions.
        """
        key = _by_dual_cost if dual else _by_cost
        ordered = self.dual_literals if dual else self.literals
        space = self.space
        outside = space.neg(upper)
        remaining = lower
        cubes: list[_Literal] = []
        while (point := space.witness(remaining)) is not None:
            if len(cubes) >= _MAX_TERMS:
                return None
            excess = outside
            chosen: list[_Literal] = []
            for literal in ordered:
                if excess == F_FALSE:
                    break
                if not space.evaluate(literal.function, point):
                    continue
                reduced = space.conj(excess, literal.function)
                if reduced != excess:
                    excess = reduced
                    chosen.append(literal)
            if excess != F_FALSE:
                return None
            expr, function, _ = self._minimize(
                chosen, (TRUE, F_TRUE, 0), upper, True, widen=True, key=key
            )
            cubes.append(_Literal(expr, function, (0, weight(expr))))
            remaining = space.conj(remaining, space.neg(function))
        # Later cubes can make earlier ones unnecessary. `after[i]` is the
        # union of the cubes behind position i, `before` of those kept so far.
        after = [F_FALSE] * (len(cubes) + 1)
        for index in range(len(cubes) - 1, -1, -1):
            after[index] = space.disj(after[index + 1], cubes[index].function)
        before = F_FALSE
        needed: list[_Literal] = []
        for index, cube in enumerate(cubes):
            if not space.implies(lower, space.disj(before, after[index + 1])):
                needed.append(cube)
                before = space.disj(before, cube.function)
        cubes = needed
        expr = disj(*(cube.expr for cube in cubes))
        return expr, space.disj(*(cube.function for cube in cubes)), 0

    def _implicates(self, lower: int, upper: int) -> _Solution | None:
        """Dual of :meth:`_implicants`: ``(a or b) and (c or d)``.

        Covers the complement with conjunctions and negates the result.
        """
        space = self.space
        found = self._implicants(space.neg(upper), space.neg(lower), dual=True)
        if found is None:
            return None
        return self._complement(found[0]), space.neg(found[1]), 0

    def _complement(self, expr: BoolExpr) -> BoolExpr:
        """Negate an expression, pushing the negation down to the literals.

        A negated literal is written in its preferred form: the complement
        of ``less 59`` is ``greater 60``, not ``not less 59``.
        """
        if isinstance(expr, And):
            return disj(*(self._complement(operand) for operand in expr.operands))
        if isinstance(expr, Or):
            return conj(*(self._complement(operand) for operand in expr.operands))
        preferred = self.by_function.get(self.space.neg(self._function(expr)))
        return negate(expr) if preferred is None else preferred.expr

    def _wider(self, literal: _Literal) -> list[_Literal]:
        """Return the known literals that strictly contain ``literal``."""
        found = self._wider_memo.get(literal.function)
        if found is None:
            space = self.space
            found = self._wider_memo[literal.function] = [
                other
                for other in self.literals
                if other.function != literal.function
                and space.implies(literal.function, other.function)
            ]
        return found

    def _minimize(
        self,
        literals: list[_Literal],
        rest: _Solution,
        bound: int,
        conjunction: bool,
        widen: bool = False,
        key=_by_cost,
    ) -> _Solution:
        """Drop literals that are not needed to stay within ``bound``.

        For a conjunction the result must stay inside ``bound`` (the upper
        bound); for a disjunction it must keep covering ``bound`` (the lower
        bound). Literals made redundant by a more specific one go first
        (``tcp`` next to ``tcp port 80``), then the least preferred ones;
        finally each survivor is swapped for a preferred literal if possible.

        With ``widen`` (conjunctions only), each survivor is instead replaced
        by the weakest known literal that keeps the result valid, so that a
        conjunction covers as much as it can: ``not port 80`` becomes
        ``not dst port 80`` when that is all that is needed. ``key`` orders
        literals from most to least preferred.
        """
        space = self.space
        combine = space.conj if conjunction else space.disj

        def valid(functions: list[int]) -> bool:
            combined = combine(rest[1], *functions)
            if conjunction:
                return space.implies(combined, bound)
            return space.implies(bound, combined)

        def redundant(literal: _Literal, others: list[_Literal]) -> bool:
            for other in others:
                if other is literal or other.cost[0] > literal.cost[0]:
                    continue
                if conjunction and space.implies(other.function, literal.function):
                    return True
                if not conjunction and space.implies(literal.function, other.function):
                    return True
            return False

        literals = sorted(literals, key=key)
        kept = list(literals)
        for literal in kept[::-1]:
            if redundant(literal, kept):
                kept.remove(literal)
        for literal in kept[::-1]:
            if valid([other.function for other in kept if other is not literal]):
                kept.remove(literal)

        if widen:
            for index in range(len(kept)):
                others = [other.function for i, other in enumerate(kept) if i != index]
                changed = True
                while changed:
                    changed = False
                    current = kept[index]
                    for wider in self._wider(current):
                        if wider.cost[0] <= current.cost[0] and valid([*others, wider.function]):
                            kept[index] = wider
                            changed = True
                            break
            build = conj if conjunction else disj
            expr = build(*(literal.expr for literal in kept), rest[0])
            return expr, combine(rest[1], *(literal.function for literal in kept)), rest[2]

        # Swap what is left for a preferred literal where that is still right
        # ("ip src host X" for "src host X" when "tcp" is already required).
        # The outcome depends on where swapping starts, so try both ends.
        def swapped(order: list[int]) -> list[_Literal]:
            result = list(kept)
            for index in order:
                others = [other.function for i, other in enumerate(result) if i != index]
                for better in literals:
                    if better.cost >= result[index].cost:
                        break
                    if valid([*others, better.function]):
                        result[index] = better
                        break
            return result

        indexes = list(range(len(kept)))
        kept = min(
            (swapped(indexes[::-1]), swapped(indexes)),
            key=lambda option: sum(literal.cost[2] for literal in option),
        )
        build = conj if conjunction else disj
        expr = build(*(literal.expr for literal in kept), rest[0])
        return expr, combine(rest[1], *(literal.function for literal in kept)), rest[2]
