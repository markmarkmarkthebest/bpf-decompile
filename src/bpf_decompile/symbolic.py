"""Symbolic execution of cBPF programs.

cBPF only has forward jumps, so a program is a DAG. Executing it with
symbolic register contents turns it into a *decision DAG*: every inner node
tests one comparison over packet data, every leaf accepts or rejects.

Value expressions (:class:`Expr`) are 32-bit unsigned, like the BPF machine:

* :class:`Const` - a constant.
* :class:`Len` - the packet length (``ld #pktlen``).
* :class:`Load` - ``size`` bytes of packet data at a (possibly computed) offset.
* :class:`BinOp` - an arithmetic or bitwise operation.
"""

from __future__ import annotations

import sys
from collections.abc import Iterator
from dataclasses import dataclass, fields

from .errors import UnsupportedProgramError
from .insn import (
    BPF_A,
    BPF_ABS,
    BPF_ADD,
    BPF_ALU,
    BPF_AND,
    BPF_DIV,
    BPF_IMM,
    BPF_IND,
    BPF_JA,
    BPF_JEQ,
    BPF_JGE,
    BPF_JGT,
    BPF_JMP,
    BPF_JSET,
    BPF_LD,
    BPF_LDX,
    BPF_LEN,
    BPF_LSH,
    BPF_MEM,
    BPF_MEMWORDS,
    BPF_MISC,
    BPF_MOD,
    BPF_MSH,
    BPF_MUL,
    BPF_NEG,
    BPF_OR,
    BPF_RET,
    BPF_RSH,
    BPF_ST,
    BPF_STX,
    BPF_SUB,
    BPF_TAX,
    BPF_X,
    BPF_XOR,
    SIZE_BYTES,
    Program,
    bpf_mode,
    bpf_op,
    bpf_size,
    bpf_src,
)
from .vm import alu

_U32 = 0xFFFFFFFF

#: Offsets at or above this value are Linux ancillary-data loads (SKF_AD_OFF
#: and friends), which have no pcap filter equivalent.
_SPECIAL_OFFSET = 0x80000000

_OP_SYMBOL = {
    BPF_ADD: "+", BPF_SUB: "-", BPF_MUL: "*", BPF_DIV: "/", BPF_MOD: "%",
    BPF_AND: "&", BPF_OR: "|", BPF_XOR: "^", BPF_LSH: "<<", BPF_RSH: ">>",
}  # fmt: skip
_SYMBOL_OP = {symbol: op for op, symbol in _OP_SYMBOL.items()}
_COMMUTATIVE = {"+", "*", "&", "|", "^"}


# --------------------------------------------------------------------------
# Value expressions
# --------------------------------------------------------------------------


def cached_hash(self) -> int:
    """Structural hash of a frozen dataclass, computed once per instance.

    Expressions are nested deeply and hashed constantly (interning, memo
    tables, duplicate removal); recomputing the hash each time dominates the
    run time on long programs.
    """
    try:
        return self._hash
    except AttributeError:
        value = hash((type(self).__name__, *(getattr(self, f.name) for f in fields(self))))
        object.__setattr__(self, "_hash", value)
        return value


class Expr:
    """Base class of symbolic 32-bit values."""

    __slots__ = ()


@dataclass(frozen=True)
class Const(Expr):
    """A constant value."""

    __hash__ = cached_hash

    value: int


@dataclass(frozen=True)
class Len(Expr):
    """The length of the packet on the wire."""

    __hash__ = cached_hash


@dataclass(frozen=True)
class Load(Expr):
    """``size`` bytes (1, 2 or 4) read big-endian at ``offset`` from the packet start."""

    __hash__ = cached_hash

    offset: Expr
    size: int


@dataclass(frozen=True)
class BinOp(Expr):
    """A binary operation; ``op`` is one of ``+ - * / % & | ^ << >>``."""

    __hash__ = cached_hash

    op: str
    left: Expr
    right: Expr


def binop(op: str, left: Expr, right: Expr) -> Expr:
    """Build ``left op right``, folding constants and normalizing the shape.

    Normalization keeps expressions built by different instruction sequences
    structurally equal: constants go on the right of commutative operators
    and chained constant additions are merged.
    """
    if isinstance(left, Const) and isinstance(right, Const):
        value = alu(_SYMBOL_OP[op], left.value, right.value)
        if value is not None:
            return Const(value)
    if op in _COMMUTATIVE and isinstance(left, Const):
        left, right = right, left
    if isinstance(right, Const):
        if right.value == 0 and op in ("+", "-", "|", "^", "<<", ">>"):
            return left
        if right.value == 1 and op in ("*", "/"):
            return left
        if (
            op in ("+", "&", "|", "^")
            and isinstance(left, BinOp)
            and left.op == op
            and isinstance(left.right, Const)
        ):
            merged = alu(_SYMBOL_OP[op], left.right.value, right.value)
            return binop(op, left.left, Const(merged))
    return BinOp(op, left, right)


def loads_in(expr: Expr) -> Iterator[Load]:
    """Yield every :class:`Load` inside ``expr``, including nested offsets."""
    if isinstance(expr, Load):
        yield expr
        yield from loads_in(expr.offset)
    elif isinstance(expr, BinOp):
        yield from loads_in(expr.left)
        yield from loads_in(expr.right)


def max_value(expr: Expr) -> int:
    """Return an upper bound of the values ``expr`` can take."""
    if isinstance(expr, Const):
        return expr.value
    if isinstance(expr, Load):
        return (1 << (8 * expr.size)) - 1
    if isinstance(expr, BinOp):
        if expr.op == "&":
            return min(max_value(expr.left), max_value(expr.right))
        if expr.op in ("/", ">>") and isinstance(expr.right, Const):
            value = alu(_SYMBOL_OP[expr.op], max_value(expr.left), expr.right.value)
            return _U32 if value is None else value
        if expr.op == "%" and isinstance(expr.right, Const) and expr.right.value:
            return expr.right.value - 1
    return _U32


# --------------------------------------------------------------------------
# Decision DAG
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Cmp:
    """A comparison ``left op right`` where ``op`` is ``==``, ``>`` or ``>=``.

    ``jset`` is represented as ``(left & right) == 0`` with the branches
    swapped, so three operators are enough.
    """

    __hash__ = cached_hash

    op: str
    left: Expr
    right: Expr

    def exprs(self) -> tuple[Expr, Expr]:
        """Return both operands."""
        return (self.left, self.right)


class Node:
    """A node of the decision DAG; nodes are interned and compared by identity."""

    __slots__ = ()


class Leaf(Node):
    """A terminal node: the packet is accepted or rejected."""

    __slots__ = ("accept",)

    def __init__(self, accept: bool):
        self.accept = accept

    def __repr__(self) -> str:
        return "ACCEPT" if self.accept else "REJECT"


ACCEPT = Leaf(True)
REJECT = Leaf(False)


class Branch(Node):
    """An inner node: go to ``true`` if ``cond`` holds, else to ``false``."""

    __slots__ = ("cond", "true", "false")

    def __init__(self, cond: Cmp, true: Node, false: Node):
        self.cond = cond
        self.true = true
        self.false = false

    def __repr__(self) -> str:
        return f"Branch({self.cond!r})"


def iter_nodes(root: Node) -> Iterator[Branch]:
    """Yield every :class:`Branch` reachable from ``root`` once, parents first."""
    seen: set[int] = set()
    stack = [root]
    while stack:
        node = stack.pop()
        if isinstance(node, Leaf) or id(node) in seen:
            continue
        seen.add(id(node))
        yield node
        stack.append(node.false)
        stack.append(node.true)


# --------------------------------------------------------------------------
# Liveness
# --------------------------------------------------------------------------


def _uses_defs(insn) -> tuple[set, set]:
    """Return the registers an instruction reads and writes.

    Registers are ``"A"``, ``"X"`` and scratch slot numbers.
    """
    code, cls = insn.code, insn.cls
    if cls == BPF_LD:
        mode = bpf_mode(code)
        if mode == BPF_IND:
            return {"X"}, {"A"}
        if mode == BPF_MEM:
            return {insn.k}, {"A"}
        return set(), {"A"}
    if cls == BPF_LDX:
        return ({insn.k} if bpf_mode(code) == BPF_MEM else set()), {"X"}
    if cls == BPF_ST:
        return {"A"}, {insn.k}
    if cls == BPF_STX:
        return {"X"}, {insn.k}
    if cls == BPF_ALU:
        uses = {"A"}
        if bpf_op(code) != BPF_NEG and bpf_src(code) == BPF_X:
            uses.add("X")
        return uses, {"A"}
    if cls == BPF_JMP:
        if bpf_op(code) == BPF_JA:
            return set(), set()
        return ({"A", "X"} if bpf_src(code) == BPF_X else {"A"}), set()
    if cls == BPF_RET:
        return ({"A"} if code & BPF_A else set()), set()
    if code & 0xF8 == BPF_TAX:
        return {"A"}, {"X"}
    return {"X"}, {"A"}


def _successors(pc: int, insn) -> list[int]:
    if insn.cls == BPF_RET:
        return []
    if insn.cls == BPF_JMP:
        if bpf_op(insn.code) == BPF_JA:
            return [pc + 1 + insn.k]
        return [pc + 1 + insn.jt, pc + 1 + insn.jf]
    return [pc + 1]


def liveness(program: Program) -> list[frozenset]:
    """Compute the registers that are live on entry to each instruction."""
    live: list[frozenset] = [frozenset()] * len(program)
    for pc in range(len(program) - 1, -1, -1):
        insn = program[pc]
        out: set = set()
        for succ in _successors(pc, insn):
            if succ < len(program):
                out |= live[succ]
        uses, defs = _uses_defs(insn)
        live[pc] = frozenset(uses | (out - defs))
    return live


# --------------------------------------------------------------------------
# Symbolic executor
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class _State:
    a: Expr | None
    x: Expr | None
    mem: tuple[Expr | None, ...]
    pending: frozenset[Load]


_ZERO = Const(0)


def symbolic_execute(program: Program) -> Node:
    """Turn a program into its decision DAG.

    Registers and scratch memory start at zero. Loads whose value is never
    tested before the packet is accepted still reject truncated packets, so
    they are kept as explicit ``load >= 0`` tests.

    Raises:
        UnsupportedProgramError: The program uses Linux ancillary-data loads
            or falls off its end.

    Example:
        >>> from bpf_decompile import parse
        >>> symbolic_execute(parse("1,6 0 0 1"))
        ACCEPT
    """
    live = liveness(program)
    interned: dict[tuple, Branch] = {}
    memo: dict[tuple[int, _State], Node] = {}
    count = len(program)

    def branch(cond: Cmp, true: Node, false: Node) -> Node:
        if true is false:
            return true
        key = (cond, id(true), id(false))
        node = interned.get(key)
        if node is None:
            node = interned[key] = Branch(cond, true, false)
        return node

    def packet_load(offset: Expr, size: int, pc: int) -> Load:
        if isinstance(offset, Const) and offset.value >= _SPECIAL_OFFSET:
            raise UnsupportedProgramError(
                f"instruction {pc}: ancillary-data load (offset {offset.value:#x}) "
                "has no pcap filter equivalent"
            )
        return Load(offset, size)

    def run(pc: int, a: Expr, x: Expr, mem: tuple[Expr, ...], pending: frozenset[Load]) -> Node:
        while True:
            if pc >= count:
                raise UnsupportedProgramError("execution falls off the end of the program")
            alive = live[pc]
            state = _State(
                a if "A" in alive else None,
                x if "X" in alive else None,
                tuple(value if slot in alive else None for slot, value in enumerate(mem)),
                pending,
            )
            key = (pc, state)
            if key in memo:
                return memo[key]
            insn = program[pc]
            code, k, cls = insn.code, insn.k, insn.cls

            if cls == BPF_RET:
                if code & BPF_A:
                    if isinstance(a, Const):
                        result: Node = ACCEPT if a.value else REJECT
                    else:
                        left = pending - frozenset(loads_in(a))
                        result = branch(Cmp("==", a, _ZERO), REJECT, guard(left))
                else:
                    result = guard(pending) if k else REJECT
                memo[key] = result
                return result

            if cls == BPF_JMP and bpf_op(code) != BPF_JA:
                result = jump(pc, insn, a, x, mem, pending)
                memo[key] = result
                return result

            if cls == BPF_JMP:
                pc += 1 + k
                continue
            if cls == BPF_LD:
                mode = bpf_mode(code)
                if mode in (BPF_ABS, BPF_IND):
                    offset = Const(k) if mode == BPF_ABS else binop("+", x, Const(k))
                    a = packet_load(offset, SIZE_BYTES[bpf_size(code)], pc)
                    pending = pending | {a}
                elif mode == BPF_LEN:
                    a = Len()
                elif mode == BPF_MEM:
                    a = mem[k]
                else:
                    a = Const(k)
            elif cls == BPF_LDX:
                mode = bpf_mode(code)
                if mode == BPF_MSH:
                    byte = packet_load(Const(k), 1, pc)
                    pending = pending | {byte}
                    x = binop("<<", binop("&", byte, Const(0xF)), Const(2))
                elif mode == BPF_LEN:
                    x = Len()
                elif mode == BPF_MEM:
                    x = mem[k]
                else:
                    assert mode == BPF_IMM
                    x = Const(k)
            elif cls == BPF_ST:
                mem = mem[:k] + (a,) + mem[k + 1 :]
            elif cls == BPF_STX:
                mem = mem[:k] + (x,) + mem[k + 1 :]
            elif cls == BPF_ALU:
                op = bpf_op(code)
                if op == BPF_NEG:
                    a = binop("-", _ZERO, a)
                else:
                    operand = x if bpf_src(code) == BPF_X else Const(k)
                    a = binop(_OP_SYMBOL[op], a, operand)
            else:
                assert cls == BPF_MISC
                if code & 0xF8 == BPF_TAX:
                    x = a
                else:
                    a = x
            pc += 1

    def guard(pending: frozenset[Load]) -> Node:
        node: Node = ACCEPT
        for load in sorted(pending, key=repr, reverse=True):
            node = branch(Cmp(">=", load, _ZERO), node, REJECT)
        return node

    def jump(pc, insn, a, x, mem, pending) -> Node:
        op = bpf_op(insn.code)
        operand = x if bpf_src(insn.code) == BPF_X else Const(insn.k)
        true_pc, false_pc = pc + 1 + insn.jt, pc + 1 + insn.jf
        if op == BPF_JSET:
            cond = Cmp("==", binop("&", a, operand), _ZERO)
            true_pc, false_pc = false_pc, true_pc
        else:
            cond = Cmp({BPF_JEQ: "==", BPF_JGT: ">", BPF_JGE: ">="}[op], a, operand)
        if isinstance(cond.left, Const) and isinstance(cond.right, Const):
            taken = evaluate_cmp(cond.op, cond.left.value, cond.right.value)
            return run(true_pc if taken else false_pc, a, x, mem, pending)
        tested = frozenset(loads_in(cond.left)) | frozenset(loads_in(cond.right))
        true = run(true_pc, a, x, mem, pending - tested)
        false = run(false_pc, a, x, mem, pending - tested)
        if true is false and true is not REJECT:
            # The comparison decides nothing, but its loads still reject
            # truncated packets.
            for load in sorted(tested & pending, key=repr):
                true = branch(Cmp(">=", load, _ZERO), true, REJECT)
            return true
        return branch(cond, true, false)

    old_limit = sys.getrecursionlimit()
    sys.setrecursionlimit(max(old_limit, 4 * count + 1000))
    try:
        return run(0, _ZERO, _ZERO, (_ZERO,) * BPF_MEMWORDS, frozenset())
    finally:
        sys.setrecursionlimit(old_limit)


def evaluate_cmp(op: str, left: int, right: int) -> bool:
    """Evaluate a :class:`Cmp` operator on concrete values."""
    if op == "==":
        return left == right
    if op == ">":
        return left > right
    return left >= right
