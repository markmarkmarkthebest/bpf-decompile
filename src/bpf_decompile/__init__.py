"""Decompile classic BPF bytecode into tcpdump/pcap filter expressions.

Typical use::

    >>> import bpf_decompile
    >>> program = bpf_decompile.parse("4,40 0 0 12,21 0 1 2048,6 0 0 65535,6 0 0 0")
    >>> bpf_decompile.decompile(program)
    'ip'
    >>> bpf_decompile.decompile_raw(program)
    'ether[12:2] = 0x800'

See :func:`decompile`, :func:`decompile_raw`, :func:`parse` and
:func:`verify`.
"""

from .api import decompile, decompile_raw
from .errors import (
    BpfDecompileError,
    NotLiftableError,
    ParseError,
    UnsupportedProgramError,
    VerificationError,
)
from .insn import Instruction, Program
from .linktypes import EN10MB, LINKTYPES, LinkType
from .parsers import dump_asm, dump_dd, dump_ddd, dump_hex, dump_raw, parse
from .pcap import FilterCompileError, compile_filter
from .verify import verify

__all__ = [
    "EN10MB",
    "LINKTYPES",
    "BpfDecompileError",
    "FilterCompileError",
    "Instruction",
    "LinkType",
    "NotLiftableError",
    "ParseError",
    "Program",
    "UnsupportedProgramError",
    "VerificationError",
    "compile_filter",
    "decompile",
    "decompile_raw",
    "dump_asm",
    "dump_dd",
    "dump_ddd",
    "dump_hex",
    "dump_raw",
    "parse",
    "verify",
]
