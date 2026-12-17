"""The public decompilation entry points."""

from __future__ import annotations

from .boolexpr import And, Atom, BoolExpr, Not, Or, atoms, structure
from .candidates import PRIMITIVE, RAW
from .errors import NotLiftableError, UnsupportedProgramError
from .insn import Program
from .lift import lift
from .linktypes import EN10MB, LinkType
from .mdd import Space
from .parsers import parse
from .render import render
from .symbolic import Leaf, Node, symbolic_execute
from .verify import verify as verify_filter


def _program(program: Program | bytes | bytearray | str) -> Program:
    return program if isinstance(program, Program) else parse(program)


def _dag(program: Program) -> Node:
    dag = symbolic_execute(program)
    dag = Space([dag]).prune(dag)
    if isinstance(dag, Leaf) and not dag.accept:
        raise UnsupportedProgramError("the program rejects every packet")
    return dag


def demorgan(expr: BoolExpr) -> BoolExpr:
    """Rewrite ``not (a or not b)`` as ``not a and b`` where that reads better.

    De Morgan's law is applied to a negated group when most of its operands
    are themselves negated. The order of evaluation does not change.
    """
    if isinstance(expr, Atom):
        return expr
    if isinstance(expr, (And, Or)):
        return type(expr)(tuple(demorgan(operand) for operand in expr.operands))
    assert isinstance(expr, Not)
    inner = demorgan(expr.operand)
    if isinstance(inner, (And, Or)):
        negated = sum(isinstance(operand, Not) for operand in inner.operands)
        if 2 * negated > len(inner.operands):
            dual = Or if isinstance(inner, And) else And
            return dual(
                tuple(
                    operand.operand if isinstance(operand, Not) else demorgan(Not(operand))
                    for operand in inner.operands
                )
            )
    return Not(inner)


def _raw(dag: Node, linktype: LinkType) -> str:
    expr = structure(dag)
    if isinstance(expr, (Atom, Not, And, Or)):
        expr = demorgan(expr)
    return render(expr, linktype)


def decompile_raw(
    program: Program | bytes | bytearray | str,
    linktype: LinkType = EN10MB,
    verify: bool = False,
) -> str:
    """Decompile a program to a low-level pcap filter.

    The result only uses byte-level tests on the link-layer accessor, such
    as ``ether[12:2] = 0x800``. It mirrors the program's control flow, so it
    exists for every program pcap syntax can express at all.

    Args:
        program: A :class:`~bpf_decompile.insn.Program`, or serialized
            bytecode in any format :func:`~bpf_decompile.parsers.parse`
            detects.
        linktype: Link-layer type the program was compiled for.
        verify: Recompile the result and compare it with the program on
            generated packets, truncated ones included, before returning it.

    Returns:
        The filter string; empty if the program accepts every packet.

    Raises:
        ParseError: ``program`` is serialized and malformed.
        UnsupportedProgramError: pcap syntax cannot express the program.
        VerificationError: ``verify`` is set and the check failed.

    Example:
        >>> decompile_raw("4,40 0 0 12,21 0 1 2048,6 0 0 65535,6 0 0 0")
        'ether[12:2] = 0x800'
    """
    program = _program(program)
    result = _raw(_dag(program), linktype)
    if verify:
        # libpcap's optimizer removes loads whose value cannot matter, so the
        # behaviour on truncated packets is checked against unoptimized code.
        verify_filter(program, result, linktype)
        verify_filter(program, result, linktype, truncated=True, optimize=False)
    return result


def decompile(
    program: Program | bytes | bytearray | str,
    linktype: LinkType = EN10MB,
    strict: bool = True,
    verify: bool = False,
) -> str:
    """Decompile a program to an idiomatic tcpdump filter.

    Args:
        program: A :class:`~bpf_decompile.insn.Program`, or serialized
            bytecode in any format :func:`~bpf_decompile.parsers.parse`
            detects.
        linktype: Link-layer type the program was compiled for.
        strict: If true (the default), the result consists only of named
            primitives (``ip``, ``tcp port 80``, ``host 10.0.0.1``...) and
            :class:`~bpf_decompile.errors.NotLiftableError` is raised when
            that is not possible. If false, byte-level tests such as
            ``tcp[13] & 0x2 != 0`` or ``ether[100] = 7`` are used for
            whatever has no named primitive.
        verify: Recompile the result and compare it with the program on
            generated packets before returning it.

    Returns:
        The filter string; empty if the program accepts every packet.

    Raises:
        ParseError: ``program`` is serialized and malformed.
        UnsupportedProgramError: pcap syntax cannot express the program.
        NotLiftableError: ``strict`` is set and the program needs byte-level
            tests; ``.best_effort`` holds the non-strict result.
        VerificationError: ``verify`` is set and the check failed.

    Example:
        >>> decompile("4,40 0 0 12,21 0 1 2048,6 0 0 65535,6 0 0 0")
        'ip'
    """
    program = _program(program)
    dag = _dag(program)
    if isinstance(dag, Leaf):
        return ""
    result = None
    lifted = lift(dag, linktype, PRIMITIVE)
    if lifted is not None:
        result = render(lifted.expr, linktype)
    else:
        mixed = lift(dag, linktype, RAW)
        if mixed is None:
            best_effort = _raw(dag, linktype)
            unlifted = [best_effort]
        else:
            best_effort = render(mixed.expr, linktype)
            unlifted = [
                atom.value for atom in atoms(mixed.expr) if mixed.levels[atom.value] > PRIMITIVE
            ]
        if strict:
            raise NotLiftableError(unlifted, best_effort)
        result = best_effort
    if verify:
        verify_filter(program, result, linktype)
    return result
