"""Checking that a filter string behaves like a cBPF program.

The check is empirical: both programs run in the reference interpreter over
packets built to exercise every path of both decision DAGs, plus mutated and
truncated variants. Identical bytecode is accepted without running anything.
"""

from __future__ import annotations

import random
from collections.abc import Iterator

from .errors import UnsupportedProgramError, VerificationError
from .insn import BPF_K, BPF_RET, Program
from .linktypes import EN10MB, LinkType
from .pcap import FilterCompileError, compile_filter
from .symbolic import (
    BinOp,
    Branch,
    Cmp,
    Const,
    Expr,
    Leaf,
    Len,
    Load,
    Node,
    evaluate_cmp,
    max_value,
    symbolic_execute,
)
from .vm import alu, execute, matches

_SYMBOL_OP = {"+": 0x00, "-": 0x10, "*": 0x20, "/": 0x30, "|": 0x40, "&": 0x50,
              "<<": 0x60, ">>": 0x70, "%": 0x90, "^": 0xA0}  # fmt: skip

#: Default size of generated packets.
_PACKET_LEN = 160


def evaluate(expr: Expr, packet: bytes | bytearray) -> int | None:
    """Evaluate a value expression on a packet.

    Returns:
        The value, or ``None`` if it reads past the end of the packet or
        divides by zero.
    """
    if isinstance(expr, Const):
        return expr.value
    if isinstance(expr, Len):
        return len(packet)
    if isinstance(expr, Load):
        offset = evaluate(expr.offset, packet)
        if offset is None or offset + expr.size > len(packet):
            return None
        return int.from_bytes(packet[offset : offset + expr.size], "big")
    assert isinstance(expr, BinOp)
    left, right = evaluate(expr.left, packet), evaluate(expr.right, packet)
    if left is None or right is None:
        return None
    return alu(_SYMBOL_OP[expr.op], left, right)


def _force(packet: bytearray, cmp: Cmp, wanted: bool, rng: random.Random) -> None:
    """Best-effort edit of ``packet`` so that ``cmp`` evaluates to ``wanted``."""
    if not isinstance(cmp.right, Const):
        return
    constant = cmp.right.value
    target, mask = cmp.left, None
    if isinstance(target, BinOp) and target.op == "&" and isinstance(target.right, Const):
        target, mask = target.left, target.right.value
    top = max_value(cmp.left)
    if cmp.op == "==":
        choices = [constant] if wanted else [constant ^ 1, constant + 1, rng.randrange(top + 1)]
    elif cmp.op == ">":
        choices = [constant + 1, top] if wanted else [constant, 0]
    else:
        choices = [constant, top] if wanted else [constant - 1, 0]
    choices = [
        value for value in choices
        if 0 <= value <= top and evaluate_cmp(cmp.op, value, constant) == wanted
    ]  # fmt: skip
    if not choices:
        return
    value = rng.choice(choices)
    if isinstance(target, Len):
        if value > 4096:
            return
        if value < len(packet):
            del packet[value:]
        else:
            packet.extend(rng.randbytes(value - len(packet)))
        return
    if not isinstance(target, Load):
        return
    offset = evaluate(target.offset, packet)
    if offset is None or offset > 4096:
        return
    end = offset + target.size
    if end > len(packet):
        packet.extend(rng.randbytes(end - len(packet)))
    if mask is not None:
        current = int.from_bytes(packet[offset:end], "big")
        value = (current & ~mask) | (value & mask)
    packet[offset:end] = (value & ((1 << (8 * target.size)) - 1)).to_bytes(target.size, "big")


def _paths(root: Node, limit: int, rng: random.Random) -> Iterator[list[tuple[Cmp, bool]]]:
    """Yield up to ``limit`` root-to-leaf paths, exhaustively if they fit."""
    count = 0
    stack: list[tuple[Node, list[tuple[Cmp, bool]]]] = [(root, [])]
    while stack and count < limit:
        node, path = stack.pop()
        if isinstance(node, Leaf):
            count += 1
            yield path
            continue
        assert isinstance(node, Branch)
        children = [(node.true, [*path, (node.cond, True)]),
                    (node.false, [*path, (node.cond, False)])]  # fmt: skip
        rng.shuffle(children)
        stack.extend(children)


def generate_packets(dags: list[Node], paths: int = 400, seed: int = 0) -> Iterator[bytes]:
    """Build packets that exercise the paths of the given decision DAGs.

    For every path, packets are built on a zeroed and on a random
    background, each followed by a randomly truncated copy.

    Args:
        dags: Decision DAGs whose comparisons steer the packet contents.
        paths: Maximum number of paths followed per DAG.
        seed: Seed of the pseudo-random generator; results are reproducible.
    """
    rng = random.Random(seed)
    yield b""
    for _ in range(8):
        yield rng.randbytes(_PACKET_LEN)
    for dag in dags:
        for path in _paths(dag, paths, rng):
            for background in (bytes(_PACKET_LEN), rng.randbytes(_PACKET_LEN)):
                packet = bytearray(background)
                for cmp, wanted in path:
                    _force(packet, cmp, wanted, rng)
                # A second pass repairs conditions broken by later edits.
                for cmp, wanted in path:
                    _force(packet, cmp, wanted, rng)
                yield bytes(packet)
                if packet:
                    yield bytes(packet[: rng.randrange(len(packet))])


def _same_code(first: Program, second: Program) -> bool:
    """Return whether two programs are identical up to the accepted length."""

    def normalized(program: Program) -> list[tuple[int, int, int, int]]:
        return [
            (code, jt, jf, int(k != 0) if code == (BPF_RET | BPF_K) else k)
            for code, jt, jf, k in program.as_tuples()
        ]

    return normalized(first) == normalized(second)


def find_difference(
    first: Program, second: Program, paths: int = 400, seed: int = 0, truncated: bool = False
) -> bytes | None:
    """Search for a packet that only one of the two programs accepts.

    Args:
        first: One program.
        second: The other program.
        paths: Maximum number of execution paths explored per program.
        seed: Seed for packet generation.
        truncated: Also count packets too short for a load that one of the
            programs performs. Such a packet is rejected by whichever
            program reads past its end first, so two filters that test the
            same conditions in a different order can disagree on it.

    Returns:
        A distinguishing packet, or ``None`` if none was found.

    Raises:
        UnsupportedProgramError: A program cannot be executed symbolically.
    """
    if _same_code(first, second):
        return None
    dags = [symbolic_execute(first), symbolic_execute(second)]
    for packet in generate_packets(dags, paths, seed):
        first_value, first_aborted = execute(first, packet)
        second_value, second_aborted = execute(second, packet)
        if not truncated and (first_aborted or second_aborted):
            continue
        if bool(first_value) != bool(second_value):
            return packet
    return None


def verify(
    program: Program,
    expression: str,
    linktype: LinkType = EN10MB,
    paths: int = 400,
    seed: int = 0,
    truncated: bool = False,
    optimize: bool = True,
) -> None:
    """Check that a filter expression is equivalent to a program.

    The expression is compiled with libpcap and compared with ``program``
    on generated packets.

    Args:
        program: The original cBPF program.
        expression: The pcap filter to check, e.g. a decompilation result.
        linktype: Link-layer type both are meant for.
        paths: Maximum number of execution paths explored per program.
        seed: Seed for packet generation.
        truncated: Also require agreement on packets too short for a load
            one of the programs performs (see :func:`find_difference`).
        optimize: Compile ``expression`` with libpcap's optimizer. The
            optimizer drops loads whose value cannot change the outcome,
            which changes what happens to truncated packets; pass ``False``
            together with ``truncated=True``.

    Raises:
        VerificationError: The expression does not compile, or a packet was
            found on which the two disagree (available as ``.packet``).

    Example:
        >>> from bpf_decompile.pcap import compile_filter
        >>> verify(compile_filter("ip or arp"), "arp or ip")
    """
    try:
        compiled = compile_filter(expression, linktype.dlt, optimize=optimize)
    except FilterCompileError as exc:
        raise VerificationError(str(exc)) from exc
    try:
        packet = find_difference(program, compiled, paths, seed, truncated)
    except UnsupportedProgramError as exc:
        raise VerificationError(f"cannot analyse the program: {exc}") from exc
    if packet is not None:
        verdict = "accepts" if matches(program, packet) else "rejects"
        raise VerificationError(
            f"the program {verdict} packet {packet.hex()} but {expression!r} does not agree",
            packet,
        )


__all__ = ["evaluate", "find_difference", "generate_packets", "verify"]
