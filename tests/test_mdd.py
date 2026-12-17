import pytest

from bpf_decompile import compile_filter
from bpf_decompile.mdd import FALSE, TRUE, Space
from bpf_decompile.symbolic import ACCEPT, REJECT, Cmp, Const, Load, symbolic_execute


def dags(*filters: str):
    return [symbolic_execute(compile_filter(text)) for text in filters]


def functions(*filters: str):
    nodes = dags(*filters)
    space = Space(nodes)
    return space, [space.from_dag(node) for node in nodes]


@pytest.mark.parametrize(
    ("first", "second"),
    [
        ("ip or arp", "arp or ip"),
        ("tcp port 80", "tcp src port 80 or tcp dst port 80"),
        ("host 1.2.3.4", "src host 1.2.3.4 or dst host 1.2.3.4"),
        ("not (ip or arp)", "not ip and not arp"),
        ("ip and tcp", "ip proto 6"),
        ("udp and not port 53", "not port 53 and udp"),
        ("portrange 10-20", "portrange 10-15 or portrange 16-20"),
        ("len >= 100", "greater 100"),
        ("len <= 100", "not len > 100"),
        ("ip", "ether[12:2] = 0x800"),
        # Mutually exclusive values of one field: no packet is both.
        ("ip or ip6", "not (not ip and not ip6)"),
    ],
)
def test_equivalent_filters_get_the_same_function(first, second):
    _, (f, g) = functions(first, second)
    assert f == g


@pytest.mark.parametrize(
    ("first", "second"),
    [
        ("ip", "ip6"),
        ("tcp port 80", "tcp port 81"),
        ("tcp port 80", "port 80"),
        ("host 1.2.3.4", "ip host 1.2.3.4"),
        ("portrange 10-20", "portrange 10-21"),
        ("greater 100", "greater 101"),
    ],
)
def test_different_filters_get_different_functions(first, second):
    _, (f, g) = functions(first, second)
    assert f != g


def test_implication_and_intersection():
    space, (tcp80, port80, ip, ip6, arp) = functions("tcp port 80", "port 80", "ip", "ip6", "arp")
    assert space.implies(tcp80, port80)
    assert not space.implies(port80, tcp80)
    assert space.intersects(tcp80, ip)
    assert space.intersects(tcp80, ip6)
    assert not space.intersects(tcp80, arp)
    assert not space.intersects(ip, ip6)  # one field cannot hold two values


def test_boolean_operations():
    space, (ip, arp, both) = functions("ip", "arp", "ip or arp")
    assert space.disj(ip, arp) == both
    assert space.conj(both, space.neg(arp)) == ip
    assert space.conj(ip, arp) == FALSE
    assert space.neg(space.neg(ip)) == ip
    assert space.disj(ip, space.neg(ip)) == TRUE
    assert space.conj() == TRUE
    assert space.disj() == FALSE
    assert space.neg(TRUE) == FALSE


def test_leaves():
    space = Space([ACCEPT, REJECT])
    assert space.from_dag(ACCEPT) == TRUE
    assert space.from_dag(REJECT) == FALSE


def test_impossible_and_trivial_comparisons_are_constant():
    byte = Load(Const(0), 1)
    always = Cmp(">=", byte, Const(0))
    never = Cmp("==", byte, Const(256))
    from bpf_decompile.symbolic import Branch

    space = Space([Branch(always, ACCEPT, REJECT), Branch(never, ACCEPT, REJECT)])
    assert space.atom(always) == TRUE
    assert space.atom(never) == FALSE


def test_register_comparisons_are_opaque_terms():
    _, (same, swapped, other) = functions(
        "ether[0] = ether[1]", "ether[0] = ether[1] or arp", "ether[0] = ether[2]"
    )
    assert same != other
    assert same != swapped


def test_class_of():
    (node,) = dags("portrange 10-20")
    space = Space([node])
    terms = [term for term in space._level if isinstance(term, Load) and term.size == 2]
    port = terms[-1]
    assert space.class_of(port, 9) != space.class_of(port, 10)
    assert space.class_of(port, 10) == space.class_of(port, 20)
    assert space.class_of(port, 20) != space.class_of(port, 21)


def test_witness_and_evaluate():
    space, (tcp80, arp) = functions("tcp port 80", "arp")
    point = space.witness(tcp80)
    assert point is not None
    assert space.evaluate(tcp80, point)
    assert not space.evaluate(arp, point)
    assert not space.evaluate(space.neg(tcp80), point)
    assert space.witness(space.conj(tcp80, arp)) is None
    assert space.witness(TRUE) == {}
    assert space.evaluate(TRUE, {}) and not space.evaluate(FALSE, {})


def test_prune_detects_contradictions_and_keeps_meaning():
    (never,) = dags("greater 100 and less 50")
    assert Space([never]).prune(never) is REJECT
    for expression in ("tcp port 80", "udp and not port 53", "host 1.2.3.4 or arp"):
        (node,) = dags(expression)
        pruned = Space([node]).prune(node)
        space = Space([node, pruned])
        assert space.from_dag(node) == space.from_dag(pruned)
