import pytest

from bpf_decompile import EN10MB, compile_filter
from bpf_decompile.boolexpr import And, Atom, Not, Or
from bpf_decompile.candidates import ACCESSOR, PRIMITIVE, RAW, Candidate, generate
from bpf_decompile.lift import lift, weight
from bpf_decompile.render import render
from bpf_decompile.symbolic import symbolic_execute


def dag(expression: str):
    return symbolic_execute(compile_filter(expression))


def texts(expression: str, level: int | None = None) -> set[str]:
    return {
        candidate.text
        for candidate in generate(dag(expression), EN10MB)
        if level is None or candidate.level == level
    }


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        ("ip", {"ip", "ether proto 0x0800"}),
        ("ip6", {"ip6"}),
        ("arp", {"arp"}),
        ("ip proto 6", {"tcp", "ip proto 6"}),
        ("ip6 proto 17", {"udp", "ip6 proto 17"}),
        ("icmp6", {"icmp6", "ip6 proto 58"}),
        ("host 1.2.3.4", {"host 1.2.3.4", "src host 1.2.3.4", "ip dst host 1.2.3.4"}),
        ("host 1.2.3.4", {"arp host 1.2.3.4", "rarp src host 1.2.3.4"}),
        ("net 10.0.0.0/8", {"net 10.0.0.0/8", "src net 10.0.0.0/8", "ip dst net 10.0.0.0/8"}),
        ("ip[12:4] & 0xff00ff00 = 0x0a000100", {"src net 10.0.1.0 mask 255.0.255.0"}),
        ("ip6 host ::1", {"host ::1", "ip6 src host ::1", "dst host ::1"}),
        ("ip6 net 2001:db8::/32", {"net 2001:db8::/32", "ip6 dst net 2001:db8::/32"}),
        ("port 80", {"port 80", "tcp port 80", "udp src port 80", "sctp dst port 80"}),
        ("portrange 10-20", {"portrange 10-20", "tcp dst portrange 10-20"}),
        ("ether src 00:11:22:33:44:55", {"ether src 00:11:22:33:44:55"}),
        ("ether src 00:11:22:33:44:55", {"ether host 00:11:22:33:44:55"}),
        ("ether broadcast", {"ether broadcast", "ether dst ff:ff:ff:ff:ff:ff"}),
        ("ether multicast", {"ether multicast"}),
        ("len >= 100", {"greater 100", "less 99"}),
        ("len > 100", {"greater 101", "less 100"}),
    ],
)
def test_primitive_candidates(expression, expected):
    assert expected <= texts(expression, PRIMITIVE)


def test_accessor_candidates_come_in_both_polarities():
    found = texts("tcp[13] & 2 != 0", ACCESSOR)
    assert {"tcp[13] & 2 != 0", "tcp[13] & 2 = 0", "udp[13] & 2 != 0"} <= found
    assert {"ip[9] = 6", "ip[9] != 6", "ip6[9] = 6"} <= found
    assert not any("ether[" in text for text in found)


def test_raw_candidates_cover_every_comparison():
    assert texts("ip and ether[100] = 7", RAW) == {"ether[12:2] = 0x800", "ether[100] = 7"}


def test_link_layer_bytes_get_no_accessor_candidates():
    assert texts("ether[0:4] = 0xdeadbeef", ACCESSOR) == set()


def test_candidates_are_distinct_and_ordered_by_preference():
    candidates = generate(dag("tcp port 80"), EN10MB)
    assert len({candidate.text for candidate in candidates}) == len(candidates)
    assert [candidate.level for candidate in candidates] == sorted(
        candidate.level for candidate in candidates
    )
    order = [candidate.text for candidate in candidates]
    assert order.index("port 80") < order.index("tcp port 80") < order.index("tcp src port 80")
    assert Candidate("ip", PRIMITIVE).sort_key < Candidate("ip proto 6", PRIMITIVE, 2).sort_key


def test_lift_levels():
    target = dag("tcp port 80 and ether[100] = 7")
    assert lift(target, EN10MB, PRIMITIVE) is None
    lifted = lift(target, EN10MB, RAW)
    assert render(lifted.expr, EN10MB) == "tcp port 80 and ether[100] = 7"
    assert lifted.levels["tcp port 80"] == PRIMITIVE
    assert lifted.levels["ether[100] = 7"] == RAW


def test_accessor_level_is_between_primitive_and_raw():
    # A byte of the link-layer header has no protocol-relative name...
    target = dag("tcp[13] & 2 != 0 and ether[4] = 7")
    assert lift(target, EN10MB, ACCESSOR) is None
    # ...but one behind it does: for an IP packet ether[100] is ip[86].
    lifted = lift(dag("tcp[13] & 2 != 0 and ether[100] = 7"), EN10MB, ACCESSOR)
    assert render(lifted.expr, EN10MB) == "ip[86] = 7 and tcp[13] & 2 != 0"
    lifted = lift(dag("tcp[13] & 2 != 0"), EN10MB, ACCESSOR)
    assert render(lifted.expr, EN10MB) == "tcp[13] & 2 != 0"


def test_prefers_named_primitive_over_equivalent_raw_test():
    lifted = lift(dag("ether[12:2] = 0x800"), EN10MB, RAW)
    assert lifted.expr == Atom("ip")


def test_weight_prefers_short_positive_flat_expressions():
    a, b, c = Atom("a"), Atom("b"), Atom("c")
    assert weight(a) < weight(Not(a)) < weight(And((a, b)))
    assert weight(And((a, b))) < weight(And((a, Not(b))))
    assert weight(And((a, b, c))) < weight(And((a, Or((b, c)))))
