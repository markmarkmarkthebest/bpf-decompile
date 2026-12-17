"""Exception hierarchy for :mod:`bpf_decompile`."""

from __future__ import annotations


class BpfDecompileError(Exception):
    """Base class for every error raised by this package."""


class ParseError(BpfDecompileError):
    """The serialized program could not be parsed or is structurally invalid."""


class UnsupportedProgramError(BpfDecompileError):
    """The program is valid cBPF but cannot be expressed as a pcap filter.

    Raised for constructs pcap filter syntax has no equivalent for, such as
    Linux ancillary-data loads (``SKF_AD_*``) or a program that rejects every
    packet.
    """


class NotLiftableError(BpfDecompileError):
    """Strict decompilation failed: part of the program has no high-level form.

    Attributes:
        unlifted: The raw pcap sub-expressions (as strings) that could not be
            turned into named primitives.
        best_effort: The mixed filter string that ``decompile(strict=False)``
            would have returned.
    """

    def __init__(self, unlifted: list[str], best_effort: str):
        self.unlifted = list(unlifted)
        self.best_effort = best_effort
        shown = "; ".join(self.unlifted)
        super().__init__(f"no high-level primitive for: {shown}")


class VerificationError(BpfDecompileError):
    """A decompiled filter does not behave like the original program.

    Attributes:
        packet: A packet on which the two programs disagree, when one was
            found (``None`` if the filter failed to compile instead).
    """

    def __init__(self, message: str, packet: bytes | None = None):
        self.packet = packet
        super().__init__(message)
