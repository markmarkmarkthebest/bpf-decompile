"""Thin wrapper around libpcap's filter compiler (via ``pcapy-ng``)."""

from __future__ import annotations

import pcapy

from .errors import BpfDecompileError
from .insn import Program

#: Snapshot length passed to ``pcap_compile``; it becomes the ``ret`` value.
DEFAULT_SNAPLEN = 262144


class FilterCompileError(BpfDecompileError):
    """libpcap rejected a filter expression."""


def compile_filter(
    expression: str,
    dlt: int = pcapy.DLT_EN10MB,
    optimize: bool = True,
    snaplen: int = DEFAULT_SNAPLEN,
) -> Program:
    """Compile a pcap filter expression to a cBPF program with libpcap.

    Args:
        expression: A tcpdump/pcap filter, e.g. ``"tcp port 80"``.
        dlt: The libpcap ``DLT_*`` link-layer type to compile for.
        optimize: Run libpcap's optimizer (what tcpdump does by default).
        snaplen: Value accepted packets are truncated to.

    Raises:
        FilterCompileError: libpcap could not compile the expression.

    Example:
        >>> len(compile_filter("ip"))
        4
    """
    try:
        compiled = pcapy.compile(dlt, snaplen, expression, int(optimize), 0xFFFFFFFF)
        return Program.from_tuples(compiled.get_bpf())
    except pcapy.PcapError as exc:
        raise FilterCompileError(f"cannot compile {expression!r}: {exc}") from exc
