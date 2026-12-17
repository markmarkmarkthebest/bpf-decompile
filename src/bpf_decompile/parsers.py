"""Parsing and serializing cBPF programs.

Supported serializations:

``ddd``
    ``tcpdump -ddd``: an instruction count, then one ``code jt jf k`` line of
    decimal numbers per instruction. The single-line comma-separated variant
    used by ``iptables -m bpf`` / ``nfbpf_compile`` is accepted too.
``dd``
    ``tcpdump -dd``: a C array fragment, ``{ 0x28, 0, 0, 0x0000000c },``.
``asm``
    ``tcpdump -d``: a human-readable listing, ``(000) ldh      [12]``.
``raw``
    A binary array of 8-byte ``struct sock_filter`` records.
``hex``
    The ``raw`` form as a hexadecimal string.
"""

from __future__ import annotations

import re
import struct

from .errors import ParseError
from .insn import (
    BPF_A,
    BPF_ABS,
    BPF_ADD,
    BPF_ALU,
    BPF_AND,
    BPF_B,
    BPF_DIV,
    BPF_H,
    BPF_IMM,
    BPF_IND,
    BPF_JA,
    BPF_JEQ,
    BPF_JGE,
    BPF_JGT,
    BPF_JMP,
    BPF_JSET,
    BPF_K,
    BPF_LD,
    BPF_LDX,
    BPF_LEN,
    BPF_LSH,
    BPF_MEM,
    BPF_MISC,
    BPF_MOD,
    BPF_MSH,
    BPF_MUL,
    BPF_NEG,
    BPF_OR,
    BPF_RET,
    BPF_RSH,
    BPF_ST,
    BPF_STX,
    BPF_SUB,
    BPF_TAX,
    BPF_TXA,
    BPF_W,
    BPF_X,
    BPF_XOR,
    Instruction,
    Program,
    bpf_mode,
    bpf_op,
    bpf_size,
    bpf_src,
)

FORMATS = ("auto", "ddd", "dd", "asm", "raw", "hex")

_ALU_NAMES = {
    BPF_ADD: "add", BPF_SUB: "sub", BPF_MUL: "mul", BPF_DIV: "div", BPF_MOD: "mod",
    BPF_AND: "and", BPF_OR: "or", BPF_XOR: "xor", BPF_LSH: "lsh", BPF_RSH: "rsh",
}  # fmt: skip
_ALU_HEX = {BPF_AND, BPF_OR, BPF_XOR}
_JMP_NAMES = {BPF_JEQ: "jeq", BPF_JGT: "jgt", BPF_JGE: "jge", BPF_JSET: "jset"}
_LD_NAMES = {BPF_W: "ld", BPF_H: "ldh", BPF_B: "ldb"}

_ALU_BY_NAME = {name: op for op, name in _ALU_NAMES.items()}
_JMP_BY_NAME = {name: op for op, name in _JMP_NAMES.items()}
_LD_BY_NAME = {name: size for size, name in _LD_NAMES.items()}


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------


def parse(data: bytes | bytearray | str, fmt: str = "auto", byteorder: str = "little") -> Program:
    """Parse a serialized cBPF program.

    Args:
        data: The serialized program. ``bytes`` holding printable text are
            treated like ``str``.
        fmt: One of ``"auto"``, ``"ddd"``, ``"dd"``, ``"asm"``, ``"raw"`` or
            ``"hex"``. ``"auto"`` detects the format from the content.
        byteorder: ``"little"`` or ``"big"``; byte order of the machine that
            produced a ``raw``/``hex`` dump. Ignored for text formats.

    Returns:
        The validated :class:`~bpf_decompile.insn.Program`.

    Raises:
        ParseError: The input is malformed or not a valid cBPF program.

    Example:
        >>> len(parse("1,6 0 0 262144"))
        1
    """
    if fmt not in FORMATS:
        raise ParseError(f"unknown format {fmt!r}; expected one of {', '.join(FORMATS)}")
    if byteorder not in ("little", "big"):
        raise ParseError(f"byteorder must be 'little' or 'big', not {byteorder!r}")

    if fmt == "raw":
        if isinstance(data, str):
            raise ParseError("raw format needs bytes, not str")
        return parse_raw(bytes(data), byteorder)

    if isinstance(data, (bytes, bytearray)):
        data = bytes(data)
        if fmt == "auto" and not _looks_like_text(data):
            return parse_raw(data, byteorder)
        try:
            text = data.decode("ascii")
        except UnicodeDecodeError as exc:
            raise ParseError(f"{fmt} format needs ASCII text") from exc
    else:
        text = data

    if fmt == "auto":
        fmt = detect_format(text)
    if fmt == "ddd":
        return parse_ddd(text)
    if fmt == "dd":
        return parse_dd(text)
    if fmt == "asm":
        return parse_asm(text)
    return parse_hex(text, byteorder)


def _looks_like_text(data: bytes) -> bool:
    return bool(data) and all(byte in b"\t\n\r" or 0x20 <= byte < 0x7F for byte in data)


def detect_format(text: str) -> str:
    """Guess which text format a serialized program uses.

    Returns:
        ``"dd"``, ``"asm"``, ``"ddd"`` or ``"hex"``.

    Raises:
        ParseError: The text matches none of the known formats.
    """
    stripped = text.strip()
    if not stripped:
        raise ParseError("empty input")
    if "{" in stripped:
        return "dd"
    if re.search(r"[g-zG-Z#\[(]", re.sub(r"0[xX]", "", stripped)):
        return "asm"
    if re.fullmatch(r"[0-9,\s]+", stripped):
        try:
            parse_ddd(stripped)
            return "ddd"
        except ParseError:
            pass
    compact = re.sub(r"\s+", "", stripped)
    if re.fullmatch(r"(?:[0-9a-fA-F]{16})+", compact):
        return "hex"
    if re.fullmatch(r"[0-9,\s]+", stripped):
        return "ddd"  # let parse_ddd report what is wrong with it
    raise ParseError("could not detect the program format")


def parse_ddd(text: str) -> Program:
    """Parse ``tcpdump -ddd`` output or its one-line comma-separated form."""
    stripped = text.strip()
    separator = "," if "," in stripped else "\n"
    parts = [part.strip() for part in stripped.split(separator)]
    parts = [part for part in parts if part]
    if not parts:
        raise ParseError("empty input")
    try:
        count = _int(parts[0], 10)
        rows = [[_int(field, 10) for field in part.split()] for part in parts[1:]]
    except ValueError as exc:
        raise ParseError(f"invalid number in ddd program: {exc}") from exc
    if count != len(rows):
        raise ParseError(f"ddd header announces {count} instructions, found {len(rows)}")
    return Program.from_tuples(rows)


def parse_dd(text: str) -> Program:
    """Parse ``tcpdump -dd`` output (a C initializer list)."""
    rows = []
    for body in re.findall(r"\{([^{}]*)\}", text):
        fields = [field.strip() for field in body.split(",") if field.strip()]
        try:
            rows.append([_int(field, 0) for field in fields])
        except ValueError as exc:
            raise ParseError(f"invalid number in dd program: {exc}") from exc
    if not rows:
        raise ParseError("no '{ code, jt, jf, k }' entries found")
    leftover = re.sub(r"\{[^{}]*\}", "", text)
    if re.search(r"[^\s,;]", leftover):
        raise ParseError("unexpected text outside '{ ... }' entries")
    return Program.from_tuples(rows)


def parse_raw(data: bytes, byteorder: str = "little") -> Program:
    """Parse a binary array of ``struct sock_filter`` records."""
    if not data:
        raise ParseError("empty input")
    if len(data) % 8:
        raise ParseError(f"raw program length {len(data)} is not a multiple of 8")
    layout = "<HBBI" if byteorder == "little" else ">HBBI"
    return Program.from_tuples(struct.iter_unpack(layout, data))


def parse_hex(text: str, byteorder: str = "little") -> Program:
    """Parse a hexadecimal dump of ``struct sock_filter`` records."""
    compact = re.sub(r"\s+", "", text)
    try:
        data = bytes.fromhex(compact)
    except ValueError as exc:
        raise ParseError(f"invalid hex dump: {exc}") from exc
    return parse_raw(data, byteorder)


_ASM_LINE = re.compile(r"^\s*(?:\(\s*(\d+)\s*\)|(\d+)\s*:)?\s*(.*?)\s*$")
_JUMP_TAIL = re.compile(r"^(.*?)\s+jt\s+(\d+)\s+jf\s+(\d+)$")


def parse_asm(text: str) -> Program:
    """Parse a ``tcpdump -d`` assembly listing.

    The ``(NNN)`` line labels are optional; when present they must match the
    instruction's position. Jump targets are absolute instruction numbers, as
    tcpdump prints them.
    """
    lines = []
    for raw_line in text.splitlines():
        line = raw_line.split(";")[0]
        match = _ASM_LINE.match(line)
        label = match.group(1) or match.group(2)
        body = match.group(3)
        if not body:
            continue
        if label is not None and int(label) != len(lines):
            raise ParseError(f"line label ({label}) does not match position {len(lines)}")
        lines.append(body)
    if not lines:
        raise ParseError("empty input")
    insns = []
    for pc, body in enumerate(lines):
        try:
            insns.append(_assemble(pc, body))
        except ValueError as exc:
            raise ParseError(f"instruction {pc} ({body!r}): {exc}") from exc
    return Program(insns)


def _int(token: str, base: int) -> int:
    token = token.strip()
    if not re.fullmatch(r"-?(?:0[xX][0-9a-fA-F]+|\d+)", token):
        raise ValueError(f"not a number: {token!r}")
    if base == 10 and token.lower().lstrip("-").startswith("0x"):
        raise ValueError(f"not a decimal number: {token!r}")
    return int(token, base if base else 0) if base else int(token, 0)


def _relative(pc: int, target: int, limit: int) -> int:
    offset = target - pc - 1
    if not 0 <= offset <= limit:
        raise ValueError(f"jump target {target} is not a reachable forward jump")
    return offset


def _assemble(pc: int, body: str) -> Instruction:
    jt = jf = 0
    tail = _JUMP_TAIL.match(body)
    if tail:
        body = tail.group(1)
        jt = _relative(pc, int(tail.group(2)), 0xFF)
        jf = _relative(pc, int(tail.group(3)), 0xFF)
    mnemonic, _, operand = body.partition(" ")
    mnemonic = mnemonic.lower()
    operand = re.sub(r"\s+", "", operand).lower()

    if mnemonic in _JMP_BY_NAME:
        if not tail:
            raise ValueError("conditional jump without 'jt N jf M'")
        code = BPF_JMP | _JMP_BY_NAME[mnemonic]
        if operand == "x":
            return Instruction(code | BPF_X, jt, jf, 0)
        return Instruction(code | BPF_K, jt, jf, _immediate(operand))
    if tail:
        raise ValueError("'jt/jf' on a non-conditional instruction")

    if mnemonic in _LD_BY_NAME:
        size = _LD_BY_NAME[mnemonic]
        if match := re.fullmatch(r"\[x\+(-?\w+)\]", operand):
            return Instruction(BPF_LD | size | BPF_IND, k=_int(match.group(1), 0))
        if match := re.fullmatch(r"\[(-?\w+)\]", operand):
            return Instruction(BPF_LD | size | BPF_ABS, k=_int(match.group(1), 0))
        if mnemonic == "ld":
            if operand in ("#pktlen", "#len", "len"):
                return Instruction(BPF_LD | BPF_W | BPF_LEN)
            if match := re.fullmatch(r"m\[(\d+)\]", operand):
                return Instruction(BPF_LD | BPF_MEM, k=int(match.group(1)))
            return Instruction(BPF_LD | BPF_IMM, k=_immediate(operand))
        raise ValueError(f"bad operand {operand!r}")
    if mnemonic == "ldx":
        if operand in ("#pktlen", "#len", "len"):
            return Instruction(BPF_LDX | BPF_W | BPF_LEN)
        if match := re.fullmatch(r"m\[(\d+)\]", operand):
            return Instruction(BPF_LDX | BPF_MEM, k=int(match.group(1)))
        return Instruction(BPF_LDX | BPF_IMM, k=_immediate(operand))
    if mnemonic == "ldxb":
        if match := re.fullmatch(r"4\*\(\[(\w+)\]&0xf\)", operand):
            return Instruction(BPF_LDX | BPF_B | BPF_MSH, k=_int(match.group(1), 0))
        raise ValueError(f"bad operand {operand!r}")
    if mnemonic in ("st", "stx"):
        if match := re.fullmatch(r"m\[(\d+)\]", operand):
            code = BPF_ST if mnemonic == "st" else BPF_STX
            return Instruction(code, k=int(match.group(1)))
        raise ValueError(f"bad operand {operand!r}")
    if mnemonic in _ALU_BY_NAME:
        code = BPF_ALU | _ALU_BY_NAME[mnemonic]
        if operand == "x":
            return Instruction(code | BPF_X)
        return Instruction(code | BPF_K, k=_immediate(operand))
    if mnemonic == "neg" and not operand:
        return Instruction(BPF_ALU | BPF_NEG)
    if mnemonic == "ja":
        return Instruction(BPF_JMP | BPF_JA, k=_relative(pc, _int(operand, 0), 0xFFFFFFFF))
    if mnemonic == "ret":
        if operand in ("", "a"):
            return Instruction(BPF_RET | BPF_A)
        return Instruction(BPF_RET | BPF_K, k=_immediate(operand))
    if mnemonic == "tax" and not operand:
        return Instruction(BPF_MISC | BPF_TAX)
    if mnemonic == "txa" and not operand:
        return Instruction(BPF_MISC | BPF_TXA)
    raise ValueError("unknown instruction")


def _immediate(operand: str) -> int:
    if not operand.startswith("#"):
        raise ValueError(f"expected '#value', got {operand!r}")
    return _int(operand[1:], 0)


# --------------------------------------------------------------------------
# Serializing
# --------------------------------------------------------------------------


def dump_ddd(program: Program, oneline: bool = False) -> str:
    """Serialize like ``tcpdump -ddd`` (or the comma-separated one-line form)."""
    rows = [f"{code} {jt} {jf} {k}" for code, jt, jf, k in program.as_tuples()]
    if oneline:
        return ",".join([str(len(rows)), *rows])
    return "\n".join([str(len(rows)), *rows]) + "\n"


def dump_dd(program: Program) -> str:
    """Serialize like ``tcpdump -dd``."""
    return "".join(
        f"{{ {code:#x}, {jt}, {jf}, 0x{k:08x} }},\n" for code, jt, jf, k in program.as_tuples()
    )


def dump_raw(program: Program, byteorder: str = "little") -> bytes:
    """Serialize as a binary array of ``struct sock_filter`` records."""
    layout = "<HBBI" if byteorder == "little" else ">HBBI"
    return b"".join(struct.pack(layout, *fields) for fields in program.as_tuples())


def dump_hex(program: Program, byteorder: str = "little") -> str:
    """Serialize as a hexadecimal dump of ``struct sock_filter`` records."""
    return dump_raw(program, byteorder).hex()


def dump_asm(program: Program) -> str:
    """Serialize like ``tcpdump -d``."""
    return "".join(
        f"({pc:03d}) {_disassemble(pc, insn)}\n" for pc, insn in enumerate(program.instructions)
    )


def _disassemble(pc: int, insn: Instruction) -> str:
    code, k = insn.code, insn.k
    cls = insn.cls

    def line(mnemonic: str, operand: str = "") -> str:
        return f"{mnemonic:<8} {operand}".rstrip()

    if cls == BPF_LD:
        mode = bpf_mode(code)
        name = _LD_NAMES[bpf_size(code)]
        if mode == BPF_ABS:
            return line(name, f"[{k}]")
        if mode == BPF_IND:
            return line(name, f"[x + {k}]")
        if mode == BPF_LEN:
            return line("ld", "#pktlen")
        if mode == BPF_MEM:
            return line("ld", f"M[{k}]")
        return line("ld", f"#{k:#x}")
    if cls == BPF_LDX:
        mode = bpf_mode(code)
        if mode == BPF_MSH:
            return line("ldxb", f"4*([{k}]&0xf)")
        if mode == BPF_LEN:
            return line("ldx", "#pktlen")
        if mode == BPF_MEM:
            return line("ldx", f"M[{k}]")
        return line("ldx", f"#{k:#x}")
    if cls == BPF_ST:
        return line("st", f"M[{k}]")
    if cls == BPF_STX:
        return line("stx", f"M[{k}]")
    if cls == BPF_ALU:
        op = bpf_op(code)
        if op == BPF_NEG:
            return "neg"
        if bpf_src(code) == BPF_X:
            return line(_ALU_NAMES[op], "x")
        return line(_ALU_NAMES[op], f"#{k:#x}" if op in _ALU_HEX else f"#{k}")
    if cls == BPF_JMP:
        op = bpf_op(code)
        if op == BPF_JA:
            return line("ja", str(pc + 1 + k))
        operand = "x" if bpf_src(code) == BPF_X else f"#{k:#x}"
        return f"{_JMP_NAMES[op]:<8} {operand:<16} jt {pc + 1 + insn.jt}\tjf {pc + 1 + insn.jf}"
    if cls == BPF_RET:
        return "ret" if code & BPF_A else line("ret", f"#{k}")
    return "tax" if code == (BPF_MISC | BPF_TAX) else "txa"
