import pytest

from bpf_decompile import parse
from bpf_decompile.vm import alu, execute, matches, run

from .conftest import ipv4, ports


def asm(text: str):
    return parse(text, "asm")


def test_known_filter(program):
    hit = ipv4(6, ports(1234, 80))
    assert run(program, hit) == 262144
    assert matches(program, hit)
    assert not matches(program, ipv4(6, ports(80, 1234)))  # port is the source
    assert not matches(program, ipv4(17, ports(1234, 80)))  # udp
    assert not matches(program, ipv4(6, ports(1234, 80), fragment=0x0001))
    # IP options move the TCP header; the indexed load must follow.
    assert matches(program, ipv4(6, ports(1234, 80), ihl=7))


def test_out_of_bounds_load_rejects(program):
    full = ipv4(6, ports(1234, 80))
    assert execute(program, full) == (262144, False)
    assert execute(program, full[:36]) == (0, True)  # port bytes cut off
    assert execute(program, b"") == (0, True)
    assert execute(asm("ldxb 4*([0]&0xf)\nret #1"), b"") == (0, True)
    assert execute(asm("ldx #4\nld [x + 0]\nret #1"), b"\x01\x02\x03\x04\x05\x06\x07") == (
        0,
        True,
    )


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("ld [0]\nret", 0x01020304),
        ("ldh [1]\nret", 0x0203),
        ("ldb [3]\nret", 0x04),
        ("ldx #2\nldb [x + 1]\nret", 0x04),
        ("ldx #1\nldh [x + 0]\nret", 0x0203),
        ("ldx #0\nld [x + 0]\nret", 0x01020304),
        ("ld #pktlen\nret", 4),
        ("ldx #pktlen\ntxa\nret", 4),
        ("ldxb 4*([1]&0xf)\ntxa\nret", 8),
        ("ld #7\nst M[3]\nld #0\nld M[3]\nret", 7),
        ("ldx #9\nstx M[0]\nldx #0\nldx M[0]\ntxa\nret", 9),
        ("ld #5\ntax\nld #0\ntxa\nret", 5),
        ("ld #5\nadd #3\nret", 8),
        ("ld #5\nsub #7\nret", 0xFFFFFFFE),
        ("ld #0x10000\nmul #0x10000\nret", 0),
        ("ld #17\ndiv #5\nret", 3),
        ("ld #17\nmod #5\nret", 2),
        ("ld #0xf0\nand #0x3c\nret", 0x30),
        ("ld #0xf0\nor #0x0f\nret", 0xFF),
        ("ld #0xff\nxor #0x0f\nret", 0xF0),
        ("ld #1\nlsh #31\nret", 0x80000000),
        ("ld #1\nlsh #32\nret", 0),
        ("ld #0x80000000\nrsh #31\nret", 1),
        ("ld #1\nneg\nret", 0xFFFFFFFF),
        ("ld #6\nldx #3\nadd x\nret", 9),
        ("ld #6\nldx #3\ndiv x\nret", 2),
        ("ld #6\nldx #4\nmod x\nret", 2),
        ("ja 2\nret #1\nret #2", 2),
        ("ret #42", 42),
    ],
)
def test_instructions(code, expected):
    assert run(asm(code), b"\x01\x02\x03\x04") == expected


@pytest.mark.parametrize(
    ("jump", "a", "taken"),
    [
        ("jeq #5", 5, True),
        ("jeq #5", 6, False),
        ("jgt #5", 6, True),
        ("jgt #5", 5, False),
        ("jge #5", 5, True),
        ("jge #5", 4, False),
        ("jset #0x6", 4, True),
        ("jset #0x6", 9, False),
    ],
)
def test_jumps(jump, a, taken):
    program = asm(f"ld #{a}\n{jump} jt 2 jf 3\nret #1\nret #0")
    assert matches(program, b"") is taken
    with_x = asm(
        f"ld #{a}\nldx #{jump.split('#')[1]}\n{jump.split()[0]} x jt 3 jf 4\nret #1\nret #0"
    )
    assert matches(with_x, b"") is taken


def test_division_by_zero_register_rejects():
    assert execute(asm("ld #6\nldx #0\ndiv x\nret #1"), b"") == (0, True)
    assert execute(asm("ld #6\nldx #0\nmod x\nret #1"), b"") == (0, True)


def test_wirelen_is_independent_of_captured_length():
    assert run(asm("ld #pktlen\nret"), b"abc", wirelen=1500) == 1500


def test_alu_rejects_unknown_operation():
    with pytest.raises(ValueError):
        alu(0x80, 1, 2)
