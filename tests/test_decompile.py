import pytest

from bpf_decompile import (
    EN10MB,
    NotLiftableError,
    ParseError,
    UnsupportedProgramError,
    VerificationError,
    compile_filter,
    decompile,
    decompile_raw,
    parse,
)
from bpf_decompile.api import demorgan
from bpf_decompile.boolexpr import And, Atom, Not, Or

from .conftest import DDD


def asm(text: str):
    return parse(text, "asm")


def test_three_apis_on_a_liftable_program(program):
    assert decompile(program) == "ip and tcp dst port 80"
    assert decompile(program, strict=False) == "ip and tcp dst port 80"
    assert decompile_raw(program) == (
        "ether[12:2] = 0x800 and ether[23] = 6 and ether[20:2] & 0x1fff = 0 "
        "and ether[((ether[14] & 0xf) << 2) + 16:2] = 0x50"
    )
    assert decompile(DDD) == decompile(program)
    assert decompile(program, EN10MB, verify=True) == decompile(program)
    assert decompile_raw(program, EN10MB, verify=True) == decompile_raw(program)


def test_strict_raises_and_carries_the_alternatives():
    program = compile_filter("tcp port 80 and ether[100] = 7")
    with pytest.raises(NotLiftableError) as info:
        decompile(program)
    error = info.value
    assert error.unlifted == ["ether[100] = 7"]
    assert error.best_effort == "tcp port 80 and ether[100] = 7"
    assert "ether[100] = 7" in str(error)
    assert decompile(program, strict=False, verify=True) == error.best_effort
    assert "ether[100] = 7" in decompile_raw(program, verify=True)


def test_accept_everything_is_the_empty_filter():
    assert decompile("1,6 0 0 65535") == ""
    assert decompile_raw("1,6 0 0 65535") == ""
    assert decompile("1,6 0 0 65535", verify=True) == ""


def test_reject_everything_is_unsupported():
    for function in (decompile, decompile_raw):
        with pytest.raises(UnsupportedProgramError, match="rejects every packet"):
            function("1,6 0 0 0")


@pytest.mark.parametrize(
    "expression",
    [
        "greater 100 and less 50",
        "port 80 and ether[12:2] > 0x900 and ether[12:2] < 0x8000",
    ],
)
def test_contradictions_libpcap_does_not_notice_are_unsupported(expression):
    # libpcap compiles these into real programs, but no packet can pass.
    program = compile_filter(expression)
    assert len(program) > 2
    for function in (decompile, decompile_raw):
        with pytest.raises(UnsupportedProgramError, match="rejects every packet"):
            function(program)


def test_impossible_branches_are_pruned():
    # if ethertype == ip: (if ethertype == arp: accept) ; byte 23 == 6
    program = asm(
        """
        ldh [12]
        jeq #0x800 jt 2 jf 7
        jeq #0x806 jt 6 jf 4
        ret #0
        ldb [23]
        jeq #6 jt 6 jf 7
        ret #1
        ret #0
        """
    )
    assert decompile_raw(program, verify=True) == "ether[12:2] = 0x800 and ether[23] = 6"
    assert decompile(program, verify=True) == "ip proto 6"


def test_repeated_test_is_removed():
    program = asm(
        """
        ldh [12]
        jeq #0x800 jt 2 jf 7
        ldb [23]
        jeq #6 jt 4 jf 7
        ldh [12]
        jeq #0x800 jt 6 jf 7
        ret #1
        ret #0
        """
    )
    assert decompile_raw(program, verify=True) == "ether[12:2] = 0x800 and ether[23] = 6"


def test_undecisive_test_keeps_its_load():
    # Both outcomes of the comparison accept, but a packet too short for
    # the load is still rejected.
    program = asm("ldb [40]\njeq #1 jt 2 jf 2\nret #1")
    assert decompile_raw(program, verify=True) == "ether[40] >= 0"


def test_ancillary_data_is_unsupported():
    # Linux "ld vlan_tci"-style load, as produced by newer libpcap for vlan.
    program = asm("ld [-4048]\njeq #1 jt 2 jf 3\nret #1\nret #0")
    for function in (decompile, decompile_raw):
        with pytest.raises(UnsupportedProgramError, match="ancillary"):
            function(program)


def test_malformed_serialized_input():
    with pytest.raises(ParseError):
        decompile("3,6 0 0 1")


def test_ret_a_and_unused_loads():
    assert decompile_raw(asm("ldb [9]\nret"), verify=True) == "ether[9] != 0"
    # Accepts everything that is at least 101 bytes long.
    assert decompile_raw(asm("ldb [100]\nret #1"), verify=True) == "ether[100] >= 0"


def test_hand_written_program_without_libpcap_shape():
    # Scratch memory, register compare and an explicit header-length
    # computation: nothing libpcap would emit for a named primitive.
    program = asm(
        """
        ldb [14]
        and #0xf
        lsh #2
        st M[0]
        ldx M[0]
        ldh [x + 14]
        tax
        ldh [x + 0]
        jeq #0xabcd jt 9 jf 10
        ret #1
        ret #0
        """
    )
    raw = decompile_raw(program, verify=True)
    assert raw == "ether[ether[((ether[14] & 0xf) << 2) + 14:2]:2] = 0xabcd"
    with pytest.raises(NotLiftableError):
        decompile(program)
    assert decompile(program, strict=False, verify=True) == raw


def test_verification_failure_is_reported(monkeypatch):
    import bpf_decompile.api as module

    monkeypatch.setattr(module, "_raw", lambda dag, linktype: "arp")
    with pytest.raises(VerificationError) as info:
        decompile_raw(compile_filter("ip"), verify=True)
    assert info.value.packet is not None


a, b, c = Atom("a"), Atom("b"), Atom("c")


@pytest.mark.parametrize(
    ("before", "after"),
    [
        (Not(Or((Not(a), Not(b)))), And((a, b))),
        (Not(And((Not(a), Not(b), c))), Or((a, b, Not(c)))),
        (Not(Or((a, b))), Not(Or((a, b)))),  # no gain: left alone
        (Not(Or((a, Not(b)))), Not(Or((a, Not(b))))),  # tie: left alone
        (And((a, Not(Or((Not(b), Not(c)))))), And((a, And((b, c))))),
        (Not(a), Not(a)),
        (a, a),
    ],
)
def test_demorgan(before, after):
    assert demorgan(before) == after
