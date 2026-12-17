import pytest

from bpf_decompile import (
    ParseError,
    Program,
    dump_asm,
    dump_dd,
    dump_ddd,
    dump_hex,
    dump_raw,
    parse,
)
from bpf_decompile.parsers import detect_format

from .conftest import ASM, DD, DDD, TUPLES

# Exercises every instruction form the assembler knows.
EVERYTHING = """\
ld [4]
ldh [x + 2]
ldb [0]
ld #pktlen
ld M[3]
ld #0x10
ldx #7
ldx M[2]
ldx #pktlen
ldxb 4*([14]&0xf)
st M[1]
stx M[15]
add #1
sub x
mul #3
div #2
mod #5
and #0xff
or x
xor #0x1
lsh #2
rsh x
neg
tax
txa
ja 27
jeq #0x1 jt 27 jf 28
jgt x jt 28 jf 29
jge #2 jt 29 jf 30
jset #0x4 jt 30 jf 31
ret #1
ret
"""


@pytest.mark.parametrize(
    ("text", "fmt"), [(DDD, "ddd"), (DD, "dd"), (ASM, "asm")], ids=["ddd", "dd", "asm"]
)
def test_text_formats(text, fmt, program):
    assert parse(text, fmt) == program
    assert parse(text) == program  # auto-detected
    assert parse(text.encode()) == program  # text given as bytes
    assert detect_format(text) == fmt


def test_dumps_match_tcpdump_output(program):
    assert dump_ddd(program) == DDD
    assert dump_dd(program) == DD
    assert dump_asm(program) == ASM


def test_ddd_one_line(program):
    oneline = dump_ddd(program, oneline=True)
    assert "\n" not in oneline
    assert oneline.startswith("11,40 0 0 12,")
    assert parse(oneline) == program


@pytest.mark.parametrize("byteorder", ["little", "big"])
def test_raw_and_hex(byteorder, program):
    raw = dump_raw(program, byteorder)
    assert len(raw) == 8 * len(program)
    assert parse(raw, "raw", byteorder) == program
    assert parse(dump_hex(program, byteorder), "hex", byteorder) == program
    if byteorder == "little":
        assert raw[:8] == bytes.fromhex("280000000c000000")
        assert parse(raw) == program
        assert parse(bytearray(raw)) == program
        assert parse(dump_hex(program)) == program
    else:
        assert raw[:8] == bytes.fromhex("002800000000000c")


def test_wrong_byteorder_is_rejected(program):
    with pytest.raises(ParseError):
        parse(dump_raw(program, "big"), "raw", "little")


def test_hex_with_whitespace(program):
    text = dump_hex(program)
    spaced = "\n".join(text[i : i + 16] for i in range(0, len(text), 16))
    assert parse(spaced) == program


def test_every_format_gives_the_same_program(program):
    serialized = [
        dump_ddd(program),
        dump_ddd(program, oneline=True),
        dump_dd(program),
        dump_asm(program),
        dump_hex(program),
        dump_raw(program),
    ]
    assert {parse(data).instructions for data in serialized} == {program.instructions}


def test_asm_all_instructions_roundtrip():
    program = parse(EVERYTHING, "asm")
    assert len(program) == 32
    assert parse(dump_asm(program)) == program
    assert parse(dump_dd(program)) == program
    assert program[25].as_tuple() == (0x05, 0, 0, 1)  # ja 27 from pc 25
    assert program[26].as_tuple() == (0x15, 0, 1, 1)
    assert program[31].code == 0x16  # ret A


def test_asm_tolerates_comments_blank_lines_and_colon_labels():
    text = "; a comment\n\n0: ld #1   ; load\n1: ret a\n"
    assert parse(text, "asm").as_tuples() == [(0x00, 0, 0, 1), (0x16, 0, 0, 0)]


def test_asm_negative_offset():
    assert parse("ld [-4096]\nret #1", "asm")[0].k == 0xFFFFF000


@pytest.mark.parametrize(
    ("text", "fmt", "message"),
    [
        ("", "auto", "empty"),
        ("   \n", "ddd", "empty"),
        ("2\n6 0 0 1\n", "ddd", "announces 2 instructions, found 1"),
        ("1\n6 0 0\n", "ddd", "expected 4 fields"),
        ("1\n6 0 0 0x10\n", "ddd", "invalid number"),
        ("1,6 0 0 zz", "ddd", "invalid number"),
        ("{ 0x6, 0, 0 },", "dd", "expected 4 fields"),
        ("{ 0x6, 0, 0, foo },", "dd", "invalid number"),
        ("nothing here", "dd", "no '{ code, jt, jf, k }' entries"),
        ("{ 0x6, 0, 0, 1 }, junk", "dd", "unexpected text"),
        ("(001) ret #1", "asm", "does not match position"),
        ("bogus #1\nret #1", "asm", "unknown instruction"),
        ("jeq #1\nret #1", "asm", "without 'jt N jf M'"),
        ("ret #1 jt 1 jf 1", "asm", "non-conditional"),
        ("jeq #1 jt 0 jf 1\nret #1", "asm", "forward jump"),
        ("ld 5\nret #1", "asm", "expected '#value'"),
        ("ldb #1\nret #1", "asm", "bad operand"),
        ("ldxb [3]\nret #1", "asm", "bad operand"),
        ("st 3\nret #1", "asm", "bad operand"),
        ("; only a comment", "asm", "empty"),
        ("zz", "hex", "invalid hex"),
        ("0600", "hex", "not a multiple of 8"),
        ("xyz{", "nope", "unknown format"),
        ("?", "auto", "could not detect"),
        ("1 2 3", "auto", "ddd"),
    ],
)
def test_malformed_text(text, fmt, message):
    with pytest.raises(ParseError, match=message):
        parse(text, fmt)


def test_malformed_binary():
    with pytest.raises(ParseError, match="multiple of 8"):
        parse(b"\x00\x01\x02", "raw")
    with pytest.raises(ParseError, match="empty"):
        parse(b"", "raw")
    with pytest.raises(ParseError, match="needs bytes"):
        parse("0600000001000000", "raw")
    with pytest.raises(ParseError, match="ASCII"):
        parse(b"\xff\xfe", "ddd")
    with pytest.raises(ParseError, match="byteorder"):
        parse(b"\x00" * 8, "raw", "middle")


def test_tuples_fixture_is_consistent():
    assert Program.from_tuples(TUPLES).as_tuples() == TUPLES
