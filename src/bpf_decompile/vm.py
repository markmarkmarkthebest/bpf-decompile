"""A reference interpreter for classic BPF.

It follows the semantics shared by the Linux kernel and libpcap's
``bpf_filter()``: 32-bit unsigned arithmetic, and a program that reads past
the end of the packet or divides by zero returns 0 (reject) immediately.
"""

from __future__ import annotations

import operator

from .insn import (
    BPF_A,
    BPF_ABS,
    BPF_ADD,
    BPF_ALU,
    BPF_AND,
    BPF_DIV,
    BPF_IMM,
    BPF_IND,
    BPF_JA,
    BPF_JEQ,
    BPF_JGE,
    BPF_JGT,
    BPF_JMP,
    BPF_LD,
    BPF_LDX,
    BPF_LEN,
    BPF_LSH,
    BPF_MEM,
    BPF_MEMWORDS,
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
    BPF_X,
    BPF_XOR,
    SIZE_BYTES,
    Program,
    bpf_mode,
    bpf_op,
    bpf_size,
    bpf_src,
)

_U32 = 0xFFFFFFFF

_ALU = {
    BPF_ADD: operator.add,
    BPF_SUB: operator.sub,
    BPF_MUL: operator.mul,
    BPF_OR: operator.or_,
    BPF_AND: operator.and_,
    BPF_XOR: operator.xor,
}


def alu(op: int, a: int, b: int) -> int | None:
    """Apply a binary cBPF ALU operation to two 32-bit values.

    Returns:
        The 32-bit result, or ``None`` for a division or modulo by zero.
    """
    if op in _ALU:
        return _ALU[op](a, b) & _U32
    if op == BPF_DIV:
        return a // b if b else None
    if op == BPF_MOD:
        return a % b if b else None
    if op == BPF_LSH:
        return (a << b) & _U32 if b < 32 else 0
    if op == BPF_RSH:
        return a >> b if b < 32 else 0
    raise ValueError(f"not a binary ALU operation: {op:#x}")


def run(program: Program, packet: bytes, wirelen: int | None = None) -> int:
    """Run a cBPF program over one packet.

    Args:
        program: The program to execute.
        packet: The captured bytes, starting at the link-layer header.
        wirelen: Original packet length reported by ``ld #pktlen``; defaults
            to ``len(packet)``.

    Returns:
        The program's return value: 0 rejects the packet, anything else
        accepts it (and is the number of bytes to keep).

    Example:
        >>> from bpf_decompile import parse
        >>> run(parse("1,6 0 0 96"), b"\\x00" * 64)
        96
    """
    return execute(program, packet, wirelen)[0]


def execute(program: Program, packet: bytes, wirelen: int | None = None) -> tuple[int, bool]:
    """Run a program and also report whether it was aborted.

    Returns:
        ``(value, aborted)``. ``aborted`` is true when the program stopped
        (returning 0) because it read past the end of the packet or divided
        by zero, rather than by reaching a ``ret``.
    """
    if wirelen is None:
        wirelen = len(packet)
    caplen = len(packet)
    a = x = 0
    mem = [0] * BPF_MEMWORDS
    pc = 0
    insns = program.instructions

    def load(offset: int, size: int) -> int | None:
        if offset + size > caplen:
            return None
        return int.from_bytes(packet[offset : offset + size], "big")

    while True:
        insn = insns[pc]
        pc += 1
        code, k, cls = insn.code, insn.k, insn.cls

        if cls == BPF_LD:
            mode = bpf_mode(code)
            if mode in (BPF_ABS, BPF_IND):
                offset = k if mode == BPF_ABS else (x + k) & _U32
                value = load(offset, SIZE_BYTES[bpf_size(code)])
                if value is None:
                    return 0, True
                a = value
            elif mode == BPF_LEN:
                a = wirelen & _U32
            elif mode == BPF_MEM:
                a = mem[k]
            else:
                a = k
        elif cls == BPF_LDX:
            mode = bpf_mode(code)
            if mode == BPF_MSH:
                value = load(k, 1)
                if value is None:
                    return 0, True
                x = (value & 0xF) << 2
            elif mode == BPF_LEN:
                x = wirelen & _U32
            elif mode == BPF_MEM:
                x = mem[k]
            else:
                assert mode == BPF_IMM
                x = k
        elif cls == BPF_ST:
            mem[k] = a
        elif cls == BPF_STX:
            mem[k] = x
        elif cls == BPF_ALU:
            op = bpf_op(code)
            if op == BPF_NEG:
                a = -a & _U32
            else:
                result = alu(op, a, x if bpf_src(code) == BPF_X else k)
                if result is None:
                    return 0, True
                a = result
        elif cls == BPF_JMP:
            op = bpf_op(code)
            if op == BPF_JA:
                pc += k
                continue
            operand = x if bpf_src(code) == BPF_X else k
            if op == BPF_JEQ:
                taken = a == operand
            elif op == BPF_JGT:
                taken = a > operand
            elif op == BPF_JGE:
                taken = a >= operand
            else:
                taken = bool(a & operand)
            pc += insn.jt if taken else insn.jf
        elif cls == BPF_RET:
            return (a if code & BPF_A else k), False
        else:
            if code & 0xF8 == BPF_TAX:
                x = a
            else:
                a = x


def matches(program: Program, packet: bytes, wirelen: int | None = None) -> bool:
    """Return whether ``program`` accepts ``packet``."""
    return run(program, packet, wirelen) != 0
