"""Stress tests: long, deeply nested and randomly generated filters.

Every case goes the whole way: the filter is compiled by libpcap, the
bytecode is decompiled, the result is compiled again and compared with the
original program on generated packets.
"""

from __future__ import annotations

import random

import pcapy
import pytest

from bpf_decompile import (
    FilterCompileError,
    LinkType,
    NotLiftableError,
    Program,
    UnsupportedProgramError,
    compile_filter,
    decompile,
    decompile_raw,
    dump_asm,
    dump_dd,
    dump_ddd,
    dump_hex,
    dump_raw,
    parse,
    verify,
)
from bpf_decompile.cli import main
from bpf_decompile.symbolic import symbolic_execute
from bpf_decompile.verify import generate_packets
from bpf_decompile.vm import matches

from .complex_corpus import MIXED, STRICT
from .generators import BYTES, NAMED, random_filter

# Deselect with `pytest -m "not stress"` for a quick run.
pytestmark = pytest.mark.stress

# --------------------------------------------------------------------------
# Hand-written long filters with pinned output
# --------------------------------------------------------------------------


@pytest.mark.parametrize(("expression", "expected"), STRICT.items(), ids=range(len(STRICT)))
def test_long_filter_lifts_to_named_primitives(expression, expected):
    program = compile_filter(expression)
    assert len(program) >= 13
    result = decompile(program, verify=True)
    assert result == expected
    assert "[" not in result  # no byte-level tests
    # Decompiling what the result compiles to stays in named primitives and
    # still describes the same packets (the order of operands may differ).
    again = decompile(compile_filter(result))
    assert "[" not in again
    verify(program, again)


@pytest.mark.parametrize(("expression", "expected"), MIXED.items(), ids=range(len(MIXED)))
def test_long_filter_with_byte_tests(expression, expected):
    program = compile_filter(expression)
    with pytest.raises(NotLiftableError) as info:
        decompile(program)
    assert info.value.best_effort == expected
    assert info.value.unlifted
    assert all("[" in fragment for fragment in info.value.unlifted)
    assert decompile(program, strict=False, verify=True) == expected


@pytest.mark.parametrize("expression", [*STRICT, *MIXED], ids=range(len(STRICT) + len(MIXED)))
def test_long_filter_raw(expression):
    program = compile_filter(expression)
    result = decompile_raw(program, verify=True)
    # Raw output only ever tests bytes and the packet length.
    assert "ether[" in result or "len" in result
    # A second round trip still describes the same packets.
    verify(program, decompile_raw(compile_filter(result)))


@pytest.mark.parametrize("expression", [*STRICT, *MIXED], ids=range(len(STRICT) + len(MIXED)))
def test_long_filter_unoptimized(expression):
    # Without libpcap's optimizer the bytecode is several times longer and
    # full of repeated tests; the meaning is the same.
    optimized = compile_filter(expression)
    program = compile_filter(expression, optimize=False)
    assert len(program) > len(optimized)
    raw = decompile_raw(program, verify=True)
    verify(optimized, raw)
    if expression in STRICT:
        result = decompile(program, verify=True)
        assert "[" not in result
    else:
        result = decompile(program, strict=False, verify=True)
    verify(optimized, result)


# --------------------------------------------------------------------------
# Generated filters of regular shape, scaled up
# --------------------------------------------------------------------------


def _hosts(count: int) -> list[str]:
    return [f"host 10.{n // 250}.{n % 250}.{n % 7 + 1}" for n in range(count)]


SCALED = {
    "or of 100 hosts": " or ".join(_hosts(100)),
    "or of 40 networks": " or ".join(f"net 10.{n}.0.0/16" for n in range(40)),
    "or of 60 tcp ports": " or ".join(f"tcp port {n}" for n in range(7000, 7120, 2)),
    "or of 14 udp port ranges": " or ".join(
        f"udp portrange {n * 100}-{n * 100 + 50}" for n in range(1, 15)
    ),
    "or of 30 ethernet addresses": " or ".join(
        f"ether host 02:00:00:00:{n:02x}:{255 - n:02x}" for n in range(30)
    ),
    "or of 12 ipv6 hosts": " or ".join(f"host 2001:db8::{n:x}" for n in range(1, 13)),
    "or of 20 ipv6 networks": " or ".join(f"net 2001:db8:{n:x}::/48" for n in range(1, 21)),
}

SCALED_AND = {
    "tcp and not 25 hosts": "tcp and " + " and ".join(f"not {host}" for host in _hosts(25)),
    "udp and not 30 ports": "udp and " + " and ".join(f"not port {n}" for n in range(50, 80)),
    "ip and not 20 networks": "ip and "
    + " and ".join(f"not net 172.{n}.0.0/16" for n in range(16, 36)),
}


@pytest.mark.parametrize("expression", SCALED.values(), ids=list(SCALED))
def test_long_disjunction_comes_back_verbatim(expression):
    program = compile_filter(expression)
    assert len(program) > 100
    assert decompile(program, verify=True) == expression
    decompile_raw(program, verify=True)


@pytest.mark.parametrize("expression", SCALED_AND.values(), ids=list(SCALED_AND))
def test_long_conjunction_comes_back_verbatim(expression):
    program = compile_filter(expression)
    assert decompile(program, verify=True) == expression
    decompile_raw(program, verify=True)


@pytest.mark.parametrize("pairs", [2, 4, 8, 16])
def test_or_of_and_pairs(pairs):
    # (host A and tcp port P) or (host B and tcp port Q) or ...
    terms = [(f"host 10.1.{n}.{n + 1}", f"port {1000 + n}") for n in range(pairs)]
    expression = " or ".join(f"({host} and tcp {port})" for host, port in terms)
    result = decompile(compile_filter(expression), verify=True)
    assert result == "tcp and (" + " or ".join(f"({port} and {host})" for host, port in terms) + ")"


@pytest.mark.parametrize(("ports", "hosts"), [(3, 3), (10, 5), (40, 19)])
def test_and_of_two_long_ors(ports, hosts):
    port_list = [f"port {n}" for n in range(20, 20 + ports)]
    host_list = [f"host 192.168.1.{n}" for n in range(1, 1 + hosts)]
    expression = f"({' or '.join(port_list)}) and ({' or '.join(host_list)})"
    result = decompile(compile_filter(expression), verify=True)
    assert result in (
        expression,
        f"({' or '.join(host_list)}) and ({' or '.join(port_list)})",
    )


@pytest.mark.parametrize("depth", [2, 4, 6, 8])
def test_deeply_nested_alternation(depth):
    # a and (b or (c and (d or ...)))
    leaves = ["tcp", "port 80", "net 10.0.0.0/8", "port 443", "greater 100", "dst port 8080",
              "src net 10.1.0.0/16", "less 1400", "not host 10.1.2.3"]  # fmt: skip
    expression = leaves[depth]
    for level in range(depth - 1, -1, -1):
        operator = "and" if level % 2 == 0 else "or"
        expression = f"{leaves[level]} {operator} ({expression})"
    program = compile_filter(expression)
    result = decompile(program, verify=True)
    assert "[" not in result
    decompile_raw(program, verify=True)


def test_very_long_program_in_every_format():
    expression = SCALED["or of 40 networks"]
    program = compile_filter(expression)
    assert len(program) > 500
    for serialized in (
        dump_ddd(program),
        dump_ddd(program, oneline=True),
        dump_dd(program),
        dump_asm(program),
        dump_hex(program),
        dump_raw(program),
        dump_raw(program, "big"),
    ):
        byteorder = "big" if serialized == dump_raw(program, "big") else "little"
        parsed = parse(serialized, byteorder=byteorder)
        assert isinstance(parsed, Program)
        assert len(parsed) == len(program)
        assert decompile(parsed) == expression


def test_command_line_on_a_long_filter(tmp_path, capsys):
    expression = next(iter(STRICT))
    path = tmp_path / "filter.ddd"
    path.write_text(dump_ddd(compile_filter(expression)))
    assert main(["--verify", str(path)]) == 0
    assert capsys.readouterr().out.strip() == STRICT[expression]
    assert main(["--raw", "--verify", str(path)]) == 0
    assert "ether[12:2] = 0x800" in capsys.readouterr().out


# --------------------------------------------------------------------------
# Other link types
# --------------------------------------------------------------------------

LINUX_SLL = LinkType("linux_sll", pcapy.DLT_LINUX_SLL, "link", 16, ethertype_offset=14)
RAW_IP = LinkType("raw", pcapy.DLT_RAW, "link", 0)
PORTABLE = [
    expression for expression in STRICT if "ether" not in expression and "arp" not in expression
]


@pytest.mark.parametrize("linktype", [LINUX_SLL, RAW_IP], ids=["linux_sll", "raw"])
@pytest.mark.parametrize("expression", PORTABLE, ids=range(len(PORTABLE)))
def test_long_filter_on_other_link_types(linktype, expression):
    program = compile_filter(expression, linktype.dlt)
    result = decompile(program, linktype, verify=True)
    assert "[" not in result
    decompile_raw(program, linktype, verify=True)


# --------------------------------------------------------------------------
# Random filters
# --------------------------------------------------------------------------


def _random_cases(seeds: range, pool: list[str], depth: int, width: int = 4):
    cases = []
    for seed in seeds:
        expression = random_filter(random.Random(seed), pool, depth, width)
        try:
            program = compile_filter(expression)
        except FilterCompileError:
            continue  # libpcap saw that the filter can never match
        if len(program) > 1:  # a single "ret" accepts everything
            cases.append(pytest.param(expression, id=str(seed)))
    return cases


def _check(expression: str, expect_named: bool) -> None:
    program = compile_filter(expression)
    try:
        raw = decompile_raw(program, verify=True)
    except UnsupportedProgramError:
        # libpcap did not notice, but no packet can satisfy the filter:
        # e.g. "tcp port 80 and udp". Both APIs must say so, and nothing
        # built to follow the program's paths may be accepted.
        with pytest.raises(UnsupportedProgramError, match="rejects every packet"):
            decompile(program)
        packets = generate_packets([symbolic_execute(program)], paths=2000)
        assert not any(matches(program, packet) for packet in packets)
        return
    assert raw
    try:
        result = decompile(program, verify=True)
        assert "[" not in result
    except NotLiftableError as error:
        assert not expect_named, f"named primitives should suffice: {error.best_effort}"
        result = decompile(program, strict=False, verify=True)
        assert result == error.best_effort
    # Whatever came out must itself be a filter libpcap accepts, and
    # decompiling its bytecode must again describe the same packets.
    again = compile_filter(result)
    verify(program, decompile(again, strict=False))


@pytest.mark.parametrize("expression", _random_cases(range(0, 150), NAMED, depth=3))
def test_random_named_filters(expression):
    _check(expression, expect_named=True)


@pytest.mark.parametrize("expression", _random_cases(range(1000, 1080), NAMED + BYTES, depth=3))
def test_random_filters_with_byte_tests(expression):
    _check(expression, expect_named=False)


@pytest.mark.parametrize("expression", _random_cases(range(2000, 2030), NAMED, depth=4))
def test_random_deep_filters(expression):
    _check(expression, expect_named=True)


@pytest.mark.parametrize("expression", _random_cases(range(3000, 3030), NAMED, depth=2, width=9))
def test_random_wide_filters(expression):
    _check(expression, expect_named=True)


@pytest.mark.parametrize("expression", _random_cases(range(4000, 4025), NAMED + BYTES, depth=2))
def test_random_unoptimized_programs(expression):
    optimized = compile_filter(expression)
    program = compile_filter(expression, optimize=False)
    try:
        raw = decompile_raw(program, verify=True)
    except UnsupportedProgramError:
        with pytest.raises(UnsupportedProgramError):
            decompile_raw(optimized)
        return
    verify(optimized, raw)
    verify(optimized, decompile(program, strict=False, verify=True))
