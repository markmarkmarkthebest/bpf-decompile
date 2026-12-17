"""Command-line interface: ``bpf-decompile``."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from .api import decompile, decompile_raw
from .errors import BpfDecompileError, NotLiftableError
from .linktypes import LINKTYPES
from .parsers import FORMATS, parse

#: Exit status when strict decompilation is not possible.
EXIT_NOT_LIFTABLE = 1
#: Exit status for invalid input, unsupported programs and failed checks.
EXIT_ERROR = 2


def build_parser() -> argparse.ArgumentParser:
    """Create the argument parser for ``bpf-decompile``."""
    parser = argparse.ArgumentParser(
        prog="bpf-decompile",
        description="Decompile a classic BPF program into a tcpdump filter expression.",
        epilog="Exit status: 0 on success, 1 if the program has no high-level form "
        "(use --best-effort or --raw), 2 on any other error.",
    )
    parser.add_argument(
        "file",
        nargs="?",
        default="-",
        help="file holding the serialized program; '-' or omitted reads standard input",
    )
    parser.add_argument(
        "-f", "--format", choices=FORMATS, default="auto",
        help="input format: tcpdump -ddd (ddd), -dd (dd), -d (asm), binary sock_filter "
        "array (raw) or its hex dump (hex); default: auto",
    )  # fmt: skip
    parser.add_argument(
        "-b", "--byteorder", choices=("little", "big"), default="little",
        help="byte order of raw/hex input (default: little)",
    )  # fmt: skip
    parser.add_argument(
        "-l", "--linktype", choices=sorted(LINKTYPES), default="en10mb",
        help="link-layer type the program was compiled for (default: en10mb)",
    )  # fmt: skip
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "-r", "--raw", action="store_true",
        help="print the low-level expression (ether[12:2] = 0x800 ...)",
    )  # fmt: skip
    mode.add_argument(
        "-e", "--best-effort", action="store_true",
        help="use byte-level tests where no named primitive exists instead of failing",
    )  # fmt: skip
    parser.add_argument(
        "-c", "--verify", action="store_true",
        help="recompile the result with libpcap and compare it with the input on "
        "generated packets",
    )  # fmt: skip
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command-line interface.

    Args:
        argv: Arguments without the program name; defaults to ``sys.argv``.

    Returns:
        The process exit status.
    """
    args = build_parser().parse_args(argv)
    try:
        if args.file == "-":
            data = sys.stdin.buffer.read()
        else:
            with open(args.file, "rb") as handle:
                data = handle.read()
    except OSError as exc:
        print(f"bpf-decompile: {exc}", file=sys.stderr)
        return EXIT_ERROR

    linktype = LINKTYPES[args.linktype]
    try:
        program = parse(data, args.format, args.byteorder)
        if args.raw:
            result = decompile_raw(program, linktype, verify=args.verify)
        else:
            result = decompile(program, linktype, strict=not args.best_effort, verify=args.verify)
    except NotLiftableError as exc:
        print(f"bpf-decompile: {exc}", file=sys.stderr)
        print(f"bpf-decompile: best effort: {exc.best_effort}", file=sys.stderr)
        return EXIT_NOT_LIFTABLE
    except BpfDecompileError as exc:
        print(f"bpf-decompile: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
