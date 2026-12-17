import pytest

from bpf_decompile import EN10MB, UnsupportedProgramError
from bpf_decompile.boolexpr import FALSE, TRUE, And, Atom, Not, Or
from bpf_decompile.render import render, render_cmp, render_value
from bpf_decompile.symbolic import BinOp, Cmp, Const, Len, Load

BYTE = Load(Const(23), 1)
WORD = Load(Const(12), 2)
IHL = BinOp("<<", BinOp("&", Load(Const(14), 1), Const(0xF)), Const(2))


@pytest.mark.parametrize(
    ("expr", "text"),
    [
        (Const(6), "6"),
        (Const(0x800), "0x800"),
        (Len(), "len"),
        (BYTE, "ether[23]"),
        (WORD, "ether[12:2]"),
        (Load(Const(26), 4), "ether[26:4]"),
        (BinOp("&", WORD, Const(0x1FFF)), "ether[12:2] & 0x1fff"),
        (BinOp("-", WORD, IHL), "ether[12:2] - ((ether[14] & 0xf) << 2)"),
        (Load(BinOp("+", IHL, Const(16)), 2), "ether[((ether[14] & 0xf) << 2) + 16:2]"),
        (BinOp("+", BYTE, Const(20)), "ether[23] + 20"),
    ],
)
def test_values(expr, text):
    assert render_value(expr, EN10MB) == text


@pytest.mark.parametrize(
    ("op", "plain", "negated"),
    [("==", "=", "!="), (">", ">", "<="), (">=", ">=", "<")],
)
def test_relations(op, plain, negated):
    cmp = Cmp(op, BYTE, Const(6))
    assert render_cmp(cmp, EN10MB) == f"ether[23] {plain} 6"
    assert render_cmp(cmp, EN10MB, negated=True) == f"ether[23] {negated} 6"


def test_lengths_are_decimal():
    assert render_cmp(Cmp(">", Len(), Const(1500)), EN10MB) == "len > 1500"


def test_load_renderer_hook():
    def hook(load):
        return "tcp[13]" if load == BYTE else None

    cmp = Cmp("==", BinOp("&", BYTE, Const(2)), Const(0))
    assert render_cmp(cmp, EN10MB, True, hook) == "tcp[13] & 2 != 0"
    assert render_cmp(Cmp("==", WORD, Const(1)), EN10MB, False, hook) == "ether[12:2] = 1"


a, b, c = (Atom(Cmp("==", Load(Const(n), 1), Const(1))) for n in range(3))


@pytest.mark.parametrize(
    ("expr", "text"),
    [
        (a, "ether[0] = 1"),
        (Not(a), "ether[0] != 1"),
        (And((a, b)), "ether[0] = 1 and ether[1] = 1"),
        # pcap gives and/or equal precedence: nested groups need parentheses.
        (Or((And((a, b)), c)), "(ether[0] = 1 and ether[1] = 1) or ether[2] = 1"),
        (And((a, Or((b, c)))), "ether[0] = 1 and (ether[1] = 1 or ether[2] = 1)"),
        (Not(Or((a, b))), "not (ether[0] = 1 or ether[1] = 1)"),
        (Atom("tcp port 80"), "tcp port 80"),
        (Not(Atom("port 53")), "not port 53"),
        (And((Atom("udp"), Not(Atom("port 53")))), "udp and not port 53"),
        (TRUE, ""),
    ],
)
def test_boolean_structure(expr, text):
    assert render(expr, EN10MB) == text


def test_reject_everything_cannot_be_rendered():
    with pytest.raises(UnsupportedProgramError, match="rejects every packet"):
        render(FALSE, EN10MB)
