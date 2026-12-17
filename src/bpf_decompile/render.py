"""Rendering boolean expressions as pcap filter syntax."""

from __future__ import annotations

from collections.abc import Callable

from .boolexpr import And, Atom, Bool, BoolExpr, Not, Or
from .errors import UnsupportedProgramError
from .linktypes import LinkType
from .symbolic import BinOp, Cmp, Const, Expr, Len, Load

_RELOP = {"==": "=", ">": ">", ">=": ">="}
_NEGATED_RELOP = {"==": "!=", ">": "<=", ">=": "<"}


LoadRenderer = Callable[[Load], "str | None"]


def render_value(
    expr: Expr,
    linktype: LinkType,
    top: bool = True,
    hexadecimal: bool = True,
    load_renderer: LoadRenderer | None = None,
) -> str:
    """Render a value expression as pcap arithmetic.

    Args:
        expr: The value to render.
        linktype: Provides the accessor keyword for packet loads.
        load_renderer: Optional hook that may return replacement text for a
            packet load (e.g. ``tcp[13]``), or ``None`` to use the default.
        top: Whether the expression is not nested in another operation;
            nested operations are parenthesized.
        hexadecimal: Print constants of 10 and above in hexadecimal.
    """
    if isinstance(expr, Const):
        return hex(expr.value) if hexadecimal and expr.value >= 10 else str(expr.value)
    if isinstance(expr, Len):
        return "len"
    if isinstance(expr, Load):
        if load_renderer is not None:
            text = load_renderer(expr)
            if text is not None:
                return text
        offset = render_value(
            expr.offset, linktype, top=True, hexadecimal=False, load_renderer=load_renderer
        )
        suffix = "" if expr.size == 1 else f":{expr.size}"
        return f"{linktype.accessor}[{offset}{suffix}]"
    assert isinstance(expr, BinOp)
    bitwise = expr.op in ("&", "|", "^")
    left = render_value(
        expr.left, linktype, top=False, hexadecimal=hexadecimal, load_renderer=load_renderer
    )
    right = render_value(
        expr.right, linktype, top=False, hexadecimal=bitwise, load_renderer=load_renderer
    )
    text = f"{left} {expr.op} {right}"
    return text if top else f"({text})"


def render_cmp(
    cmp: Cmp,
    linktype: LinkType,
    negated: bool = False,
    load_renderer: LoadRenderer | None = None,
) -> str:
    """Render a comparison, or its negation, as a pcap relation."""
    relop = (_NEGATED_RELOP if negated else _RELOP)[cmp.op]
    decimal = isinstance(cmp.left, Len)
    left = render_value(cmp.left, linktype, load_renderer=load_renderer)
    right = render_value(cmp.right, linktype, hexadecimal=not decimal, load_renderer=load_renderer)
    return f"{left} {relop} {right}"


def render(expr: BoolExpr, linktype: LinkType) -> str:
    """Render a boolean expression as a pcap filter string.

    pcap gives ``and`` and ``or`` the same precedence, so every nested
    ``and``/``or`` group is parenthesized. An expression that accepts every
    packet renders as the empty filter.

    Raises:
        UnsupportedProgramError: The expression rejects every packet, which
            pcap filter syntax cannot express.
    """
    if isinstance(expr, Bool):
        if expr.value:
            return ""
        raise UnsupportedProgramError("the program rejects every packet")
    return _render(expr, linktype)


def _render(expr: BoolExpr, linktype: LinkType) -> str:
    if isinstance(expr, Atom):
        if isinstance(expr.value, str):
            return expr.value
        return render_cmp(expr.value, linktype)
    if isinstance(expr, Not):
        inner = expr.operand
        if isinstance(inner, Atom):
            if isinstance(inner.value, str):
                return f"not {_wrap_primitive(inner.value)}"
            return render_cmp(inner.value, linktype, negated=True)
        return f"not ({_render(inner, linktype)})"
    assert isinstance(expr, (And, Or))
    word = " and " if isinstance(expr, And) else " or "
    parts = []
    for operand in expr.operands:
        text = _render(operand, linktype)
        parts.append(f"({text})" if isinstance(operand, (And, Or)) else text)
    return word.join(parts)


def _wrap_primitive(text: str) -> str:
    """Parenthesize a rendered primitive that is itself a compound expression."""
    return f"({text})" if (" and " in text or " or " in text) else text
