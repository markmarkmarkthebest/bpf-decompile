"""Classic BPF instruction model and opcode constants.

A classic BPF (cBPF) program is a list of fixed-size instructions, each made
of a 16-bit opcode, two 8-bit relative jump offsets and a 32-bit operand
(``struct sock_filter`` / ``struct bpf_insn``).
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from .errors import ParseError

# Instruction classes (low 3 bits of the opcode).
BPF_LD, BPF_LDX, BPF_ST, BPF_STX, BPF_ALU, BPF_JMP, BPF_RET, BPF_MISC = range(8)

# Load sizes.
BPF_W, BPF_H, BPF_B = 0x00, 0x08, 0x10

# Addressing modes.
BPF_IMM, BPF_ABS, BPF_IND, BPF_MEM, BPF_LEN, BPF_MSH = 0x00, 0x20, 0x40, 0x60, 0x80, 0xA0

# ALU operations.
BPF_ADD, BPF_SUB, BPF_MUL, BPF_DIV = 0x00, 0x10, 0x20, 0x30
BPF_OR, BPF_AND, BPF_LSH, BPF_RSH = 0x40, 0x50, 0x60, 0x70
BPF_NEG, BPF_MOD, BPF_XOR = 0x80, 0x90, 0xA0

# Jump operations.
BPF_JA, BPF_JEQ, BPF_JGT, BPF_JGE, BPF_JSET = 0x00, 0x10, 0x20, 0x30, 0x40

# Operand source.
BPF_K, BPF_X = 0x00, 0x08

# Return value source (BPF_RET only).
BPF_A = 0x10

# BPF_MISC operations.
BPF_TAX, BPF_TXA = 0x00, 0x80

#: Number of scratch memory slots.
BPF_MEMWORDS = 16

#: Bytes read by each load size.
SIZE_BYTES = {BPF_W: 4, BPF_H: 2, BPF_B: 1}

_U32 = 0xFFFFFFFF


def bpf_class(code: int) -> int:
    """Return the instruction class of an opcode."""
    return code & 0x07


def bpf_size(code: int) -> int:
    """Return the load-size bits of an opcode."""
    return code & 0x18


def bpf_mode(code: int) -> int:
    """Return the addressing-mode bits of an opcode."""
    return code & 0xE0


def bpf_op(code: int) -> int:
    """Return the ALU/jump operation bits of an opcode."""
    return code & 0xF0


def bpf_src(code: int) -> int:
    """Return the operand-source bit (``BPF_K`` or ``BPF_X``) of an opcode."""
    return code & 0x08


def _valid_opcodes() -> frozenset[int]:
    codes = set()
    for size in (BPF_W, BPF_H, BPF_B):
        codes.add(BPF_LD | size | BPF_ABS)
        codes.add(BPF_LD | size | BPF_IND)
    codes |= {BPF_LD | BPF_IMM, BPF_LD | BPF_MEM, BPF_LD | BPF_W | BPF_LEN}
    codes |= {BPF_LDX | BPF_IMM, BPF_LDX | BPF_MEM, BPF_LDX | BPF_W | BPF_LEN}
    codes.add(BPF_LDX | BPF_B | BPF_MSH)
    codes |= {BPF_ST, BPF_STX}
    for op in (
        BPF_ADD,
        BPF_SUB,
        BPF_MUL,
        BPF_DIV,
        BPF_OR,
        BPF_AND,
        BPF_LSH,
        BPF_RSH,
        BPF_MOD,
        BPF_XOR,
    ):
        codes |= {BPF_ALU | op | BPF_K, BPF_ALU | op | BPF_X}
    codes.add(BPF_ALU | BPF_NEG)
    codes.add(BPF_JMP | BPF_JA)
    for op in (BPF_JEQ, BPF_JGT, BPF_JGE, BPF_JSET):
        codes |= {BPF_JMP | op | BPF_K, BPF_JMP | op | BPF_X}
    codes |= {BPF_RET | BPF_K, BPF_RET | BPF_A}
    codes |= {BPF_MISC | BPF_TAX, BPF_MISC | BPF_TXA}
    return frozenset(codes)


VALID_OPCODES = _valid_opcodes()


@dataclass(frozen=True)
class Instruction:
    """One cBPF instruction.

    Attributes:
        code: 16-bit opcode.
        jt: Relative jump offset taken when a conditional jump is true.
        jf: Relative jump offset taken when a conditional jump is false.
        k: 32-bit generic operand (offset, immediate or jump distance).
    """

    code: int
    jt: int = 0
    jf: int = 0
    k: int = 0

    def __post_init__(self) -> None:
        if not 0 <= self.code <= 0xFFFF:
            raise ParseError(f"opcode out of range: {self.code}")
        if not (0 <= self.jt <= 0xFF and 0 <= self.jf <= 0xFF):
            raise ParseError(f"jump offset out of range: jt={self.jt} jf={self.jf}")
        if not -0x80000000 <= self.k <= _U32:
            raise ParseError(f"operand out of range: {self.k}")
        object.__setattr__(self, "k", self.k & _U32)

    @property
    def cls(self) -> int:
        """Instruction class (``BPF_LD``, ``BPF_JMP``...)."""
        return bpf_class(self.code)

    def as_tuple(self) -> tuple[int, int, int, int]:
        """Return ``(code, jt, jf, k)``."""
        return (self.code, self.jt, self.jf, self.k)


@dataclass(frozen=True)
class Program:
    """An immutable, validated sequence of cBPF instructions.

    Construction validates the program the way the kernel and libpcap do:
    known opcodes, in-range forward jumps, valid scratch memory indexes, no
    constant division by zero, and a final ``ret``.

    Example:
        >>> Program.from_tuples([(0x06, 0, 0, 0xFFFF)]).instructions[0].k
        65535
    """

    instructions: tuple[Instruction, ...]

    def __init__(self, instructions: Iterable[Instruction]):
        object.__setattr__(self, "instructions", tuple(instructions))
        self._validate()

    @classmethod
    def from_tuples(cls, tuples: Iterable[Iterable[int]]) -> Program:
        """Build a program from ``(code, jt, jf, k)`` tuples."""
        insns = []
        for index, fields in enumerate(tuples):
            fields = tuple(fields)
            if len(fields) != 4:
                raise ParseError(f"instruction {index}: expected 4 fields, got {len(fields)}")
            insns.append(Instruction(*fields))
        return cls(insns)

    def as_tuples(self) -> list[tuple[int, int, int, int]]:
        """Return the program as a list of ``(code, jt, jf, k)`` tuples."""
        return [insn.as_tuple() for insn in self.instructions]

    def __len__(self) -> int:
        return len(self.instructions)

    def __iter__(self) -> Iterator[Instruction]:
        return iter(self.instructions)

    def __getitem__(self, index: int) -> Instruction:
        return self.instructions[index]

    def _validate(self) -> None:
        count = len(self.instructions)
        if count == 0:
            raise ParseError("empty program")
        for pc, insn in enumerate(self.instructions):
            if insn.code not in VALID_OPCODES:
                raise ParseError(f"instruction {pc}: unknown opcode {insn.code:#x}")
            cls = insn.cls
            if cls == BPF_JMP:
                if bpf_op(insn.code) == BPF_JA:
                    targets = [pc + 1 + insn.k]
                else:
                    targets = [pc + 1 + insn.jt, pc + 1 + insn.jf]
                if any(target >= count for target in targets):
                    raise ParseError(f"instruction {pc}: jump past end of program")
            elif cls in (BPF_ST, BPF_STX) or (
                cls in (BPF_LD, BPF_LDX) and bpf_mode(insn.code) == BPF_MEM
            ):
                if insn.k >= BPF_MEMWORDS:
                    raise ParseError(f"instruction {pc}: scratch index {insn.k} out of range")
            elif cls == BPF_ALU and bpf_src(insn.code) == BPF_K:
                if bpf_op(insn.code) in (BPF_DIV, BPF_MOD) and insn.k == 0:
                    raise ParseError(f"instruction {pc}: division by zero")
        if self.instructions[-1].cls != BPF_RET:
            raise ParseError("program does not end with a ret instruction")
