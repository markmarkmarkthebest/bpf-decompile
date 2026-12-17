import pytest

from bpf_decompile import VerificationError, compile_filter, parse, verify
from bpf_decompile.symbolic import BinOp, Const, Len, Load, symbolic_execute
from bpf_decompile.verify import evaluate, find_difference, generate_packets
from bpf_decompile.vm import matches


def test_equivalent_filters_pass():
    verify(compile_filter("ip or arp"), "arp or ip")
    verify(compile_filter("tcp port 80"), "tcp src port 80 or tcp dst port 80")
    verify(compile_filter("ip"), "ip")  # identical bytecode: no packets needed
    verify(compile_filter("ip", snaplen=96), "ip")  # accepted length is irrelevant


@pytest.mark.parametrize(
    ("original", "claimed"),
    [
        ("ip", "arp"),
        ("tcp port 80", "tcp port 81"),
        ("tcp port 80", "port 80"),
        ("host 1.2.3.4", "src host 1.2.3.4"),
        ("udp and not port 53", "udp"),
        ("portrange 10-20", "portrange 10-21"),
        ("greater 100", "greater 101"),
        ("tcp[13] & 2 != 0", "tcp[13] & 4 != 0"),
        ("ip6 host ::1", "ip6 host ::2"),
        ("net 10.0.0.0/8", "net 10.0.0.0/9"),
    ],
)
def test_different_filters_fail(original, claimed):
    program = compile_filter(original)
    with pytest.raises(VerificationError) as info:
        verify(program, claimed)
    packet = info.value.packet
    assert packet is not None
    assert matches(program, packet) != matches(compile_filter(claimed), packet)
    assert packet.hex() in str(info.value)


def test_uncompilable_filter_fails_without_packet():
    with pytest.raises(VerificationError, match="cannot compile") as info:
        verify(compile_filter("ip"), "this is not a filter")
    assert info.value.packet is None


def test_unanalysable_program_fails():
    program = parse("ld [-4096]\nret", "asm")
    with pytest.raises(VerificationError, match="cannot analyse"):
        verify(program, "ip")


def test_truncated_packets_only_count_on_request():
    # Same tests in a different order: they differ only on packets too
    # short for one of the loads.
    first = compile_filter("ether[100] = 1 or len <= 50")
    second = compile_filter("len <= 50 or ether[100] = 1")
    assert find_difference(first, second) is None
    packet = find_difference(first, second, truncated=True)
    assert packet is not None and len(packet) <= 100
    with pytest.raises(VerificationError):
        verify(first, "len <= 50 or ether[100] = 1", truncated=True)


def test_generated_packets_cover_both_outcomes_and_are_reproducible():
    program = compile_filter("(tcp or udp) and (port 80 or port 443) and not host 10.0.0.1")
    dag = symbolic_execute(program)
    packets = list(generate_packets([dag]))
    assert packets == list(generate_packets([dag]))
    assert packets != list(generate_packets([dag], seed=1))
    outcomes = {matches(program, packet) for packet in packets}
    assert outcomes == {True, False}
    assert len(list(generate_packets([dag], paths=1))) < len(packets)


def test_evaluate():
    packet = bytes(range(16))
    assert evaluate(Const(7), packet) == 7
    assert evaluate(Len(), packet) == 16
    assert evaluate(Load(Const(2), 2), packet) == 0x0203
    assert evaluate(Load(Const(15), 2), packet) is None
    assert evaluate(Load(Load(Const(3), 1), 1), packet) == 3
    assert evaluate(Load(Load(Const(20), 1), 1), packet) is None
    assert evaluate(BinOp("+", Load(Const(1), 1), Const(4)), packet) == 5
    assert evaluate(BinOp("/", Const(4), Load(Const(0), 1)), packet) is None
    assert evaluate(BinOp("&", Load(Const(20), 1), Const(1)), packet) is None
