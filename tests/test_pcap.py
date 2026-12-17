import pytest

from bpf_decompile import FilterCompileError, compile_filter
from bpf_decompile.vm import run

from .conftest import ethernet


def test_compile():
    program = compile_filter("ip")
    assert program.as_tuples() == [
        (0x28, 0, 0, 12),
        (0x15, 0, 1, 0x800),
        (0x06, 0, 0, 262144),
        (0x06, 0, 0, 0),
    ]


def test_snaplen_and_optimizer_flag():
    assert run(compile_filter("ip", snaplen=96), ethernet(0x800)) == 96
    assert len(compile_filter("tcp port 80", optimize=False)) > len(compile_filter("tcp port 80"))


def test_empty_filter_accepts_everything():
    assert compile_filter("").as_tuples() == [(0x06, 0, 0, 262144)]


@pytest.mark.parametrize("expression", ["ip and", "no such primitive", "ip and arp"])
def test_errors(expression):
    with pytest.raises(FilterCompileError, match="cannot compile"):
        compile_filter(expression)
