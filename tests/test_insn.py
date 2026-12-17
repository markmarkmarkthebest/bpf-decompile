import pytest

from bpf_decompile import Instruction, ParseError, Program


def test_roundtrip_tuples(program):
    assert Program.from_tuples(program.as_tuples()) == program
    assert len(program) == 11
    assert program[0] == Instruction(0x28, 0, 0, 12)
    assert list(program)[-1].k == 0


def test_negative_operand_is_stored_unsigned():
    assert Instruction(0x20, 0, 0, -4096).k == 0xFFFFF000


@pytest.mark.parametrize(
    "fields",
    [(0x10000, 0, 0, 0), (0x06, 256, 0, 0), (0x06, 0, -1, 0), (0x06, 0, 0, 1 << 32)],
)
def test_field_ranges(fields):
    with pytest.raises(ParseError):
        Instruction(*fields)


@pytest.mark.parametrize(
    ("tuples", "message"),
    [
        ([], "empty program"),
        ([(0x28, 0, 0, 12)], "does not end with a ret"),
        ([(0xFF, 0, 0, 0), (0x06, 0, 0, 0)], "unknown opcode"),
        ([(0x15, 5, 0, 1), (0x06, 0, 0, 0)], "jump past end"),
        ([(0x05, 0, 0, 9), (0x06, 0, 0, 0)], "jump past end"),
        ([(0x02, 0, 0, 16), (0x06, 0, 0, 0)], "scratch index"),
        ([(0x60, 0, 0, 99), (0x06, 0, 0, 0)], "scratch index"),
        ([(0x34, 0, 0, 0), (0x06, 0, 0, 0)], "division by zero"),
        ([(0x06, 0, 0)], "expected 4 fields"),
    ],
)
def test_validation(tuples, message):
    with pytest.raises(ParseError, match=message):
        Program.from_tuples(tuples)
