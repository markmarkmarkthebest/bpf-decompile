"""End to end: filter -> libpcap bytecode -> serialize -> parse -> decompile -> verify."""

import pytest

from bpf_decompile import (
    NotLiftableError,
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

from .corpus import MIXED, STRICT

ALL = [*STRICT, *MIXED]
UNOPTIMIZED = {
    **{
        expression: STRICT[expression]
        for expression in (
            "ip",
            "tcp port 80",
            "host 1.2.3.4",
            "udp and not port 53",
            "ether src aa:bb:cc:dd:ee:ff",
            "ip6 host ::1",
            "tcp or udp or icmp",
            "less 64",
        )
    },
    "host 1.2.3.4 and not port 22": "host 1.2.3.4 and not port 22",
}


@pytest.mark.parametrize("expression", ALL)
def test_serialization_roundtrip(expression):
    program = compile_filter(expression)
    for serialized in (
        dump_ddd(program),
        dump_ddd(program, oneline=True),
        dump_dd(program),
        dump_hex(program),
        dump_raw(program),
    ):
        assert parse(serialized) == program
    # The assembly listing does not show operands an instruction ignores
    # (libpcap leaves junk in the k field of "tax"), so compare listings.
    listing = dump_asm(program)
    assert dump_asm(parse(listing)) == listing
    assert decompile_raw(parse(listing)) == decompile_raw(program)


@pytest.mark.parametrize("expression", ALL)
def test_raw_decompilation_is_exact(expression):
    program = compile_filter(expression)
    # verify=True also compares on truncated packets: raw output keeps the
    # order of the tests.
    result = decompile_raw(program, verify=True)
    # Decompiling the recompiled result gives an equivalent filter again.
    again = compile_filter(result)
    verify(again, decompile_raw(again, verify=True))
    verify(program, decompile_raw(again))


@pytest.mark.parametrize(("expression", "expected"), STRICT.items(), ids=list(STRICT))
def test_strict_decompilation(expression, expected):
    program = compile_filter(expression)
    result = decompile(program)
    assert result == expected
    verify(program, result)
    # The result is a fixed point: decompiling it again changes nothing.
    assert decompile(compile_filter(result)) == result


@pytest.mark.parametrize(("expression", "expected"), MIXED.items(), ids=list(MIXED))
def test_best_effort_decompilation(expression, expected):
    program = compile_filter(expression)
    with pytest.raises(NotLiftableError) as info:
        decompile(program)
    assert info.value.best_effort == expected
    assert info.value.unlifted
    assert all(fragment in expected for fragment in info.value.unlifted)
    result = decompile(program, strict=False)
    assert result == expected
    verify(program, result)


@pytest.mark.parametrize(("expression", "expected"), UNOPTIMIZED.items(), ids=list(UNOPTIMIZED))
def test_unoptimized_programs(expression, expected):
    program = compile_filter(expression, optimize=False)
    assert decompile(program, verify=True) == expected
    decompile_raw(program, verify=True)


@pytest.mark.parametrize("serializer", [dump_ddd, dump_dd, dump_asm, dump_hex, dump_raw])
def test_decompile_accepts_serialized_input(serializer):
    serialized = serializer(compile_filter("udp and not port 53"))
    assert decompile(serialized) == "udp and not port 53"
    assert decompile_raw(serialized) == decompile_raw(compile_filter("udp and not port 53"))


def test_large_filters():
    hosts = " or ".join(f"host 10.0.0.{n}" for n in range(1, 31))
    assert decompile(compile_filter(hosts)) == hosts
    ports = " or ".join(f"tcp port {n}" for n in range(8000, 8040, 2))
    assert decompile(compile_filter(ports)) == ports
