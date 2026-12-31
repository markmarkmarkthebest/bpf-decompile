# bpf-decompile

Turn classic BPF bytecode back into the tcpdump/pcap filter it came from.

```console
$ tcpdump -ddd 'udp and not port 53' | bpf-decompile
udp and not port 53
```

Given a serialized cBPF program (the output of `tcpdump -d`, `-dd` or
`-ddd`, or a `struct sock_filter` array dumped from a socket), the library
returns an equivalent filter expression: named primitives such as
`tcp port 80` or `src net 10.0.0.0/8` when the program can be described with
them, and byte-level tests such as `ether[12:2] = 0x800` otherwise.

Classic BPF only; eBPF programs are out of scope.

## Install

The project is managed with [uv](https://docs.astral.sh/uv/):

```console
$ uv sync                      # create .venv and install everything
$ uv run bpf-decompile --help
$ uv run pytest                        # everything, about three minutes
$ uv run pytest -m "not stress"        # quick run, a few seconds
```

The only runtime dependency is [`pcapy-ng`](https://pypi.org/project/pcapy-ng/),
whose wheels bundle libpcap, so neither tcpdump nor libpcap has to be
installed on the machine. Python 3.10 or newer.

## Library

```python
import bpf_decompile

program = bpf_decompile.parse(open("filter.txt").read())  # format is detected

bpf_decompile.decompile(program)  # 'ip and udp dst port 53'
bpf_decompile.decompile_raw(program)  # 'ether[12:2] = 0x800 and ether[23] = 0x11 and ...'
bpf_decompile.decompile(program, strict=False)  # named primitives where possible
```

There are three ways to ask, from most to least readable:

| Call | Result | When it cannot |
| --- | --- | --- |
| `decompile(program)` | Named primitives only: `ip`, `tcp port 80`, `host 10.0.0.1` | raises `NotLiftableError` |
| `decompile(program, strict=False)` | Named primitives, plus byte tests (`tcp[13] & 2 != 0`, `ether[100] = 7`) for the rest | falls back to the raw form |
| `decompile_raw(program)` | Byte tests on the link-layer header only, mirroring the program's control flow | raises `UnsupportedProgramError` |

All three accept a `Program` or serialized input directly, take
`linktype=` (default `EN10MB`), and take `verify=True` to check the result
against the program before returning it.

```python
from bpf_decompile import NotLiftableError, compile_filter, decompile

program = compile_filter("tcp port 80 and ether[100] = 7")
try:
    decompile(program)
except NotLiftableError as error:
    error.unlifted  # ['ether[100] = 7']
    error.best_effort  # 'tcp port 80 and ether[100] = 7'
```

Other entry points:

- `parse(data, fmt="auto", byteorder="little")` returns a `Program`.
- `dump_ddd`, `dump_dd`, `dump_asm`, `dump_raw`, `dump_hex` serialize one.
- `compile_filter(expression)` compiles a filter with libpcap.
- `verify(program, expression)` raises `VerificationError`, carrying a
  counterexample packet, if the expression does not behave like the program.

### Errors

Every exception derives from `BpfDecompileError`.

| Exception | Meaning |
| --- | --- |
| `ParseError` | The input is malformed or not a valid cBPF program. |
| `UnsupportedProgramError` | pcap syntax cannot express the program: it rejects every packet (including contradictions libpcap itself compiles, such as `greater 100 and less 50`), or uses Linux ancillary-data loads (`SKF_AD_*`). |
| `NotLiftableError` | Strict decompilation needs byte-level tests. `.unlifted` lists them, `.best_effort` is the non-strict result. |
| `VerificationError` | `verify` found a packet on which filter and program disagree (`.packet`). |
| `FilterCompileError` | libpcap rejected a filter expression. |

## Command line

```console
$ bpf-decompile [options] [FILE]        # FILE omitted or '-' reads stdin
```

| Option | Effect |
| --- | --- |
| `-f`, `--format` | `auto` (default), `ddd`, `dd`, `asm`, `raw`, `hex` |
| `-b`, `--byteorder` | `little` (default) or `big`, for `raw`/`hex` input |
| `-l`, `--linktype` | link-layer type; `en10mb` (default) |
| `-r`, `--raw` | print the raw expression |
| `-e`, `--best-effort` | allow byte-level tests instead of failing |
| `-c`, `--verify` | check the result against the input before printing |

Exit status is 0 on success, 1 when the program has no high-level form (the
best-effort result is printed on stderr), 2 for any other error.

```console
$ echo '4,40 0 0 12,21 0 1 2048,6 0 0 65535,6 0 0 0' | bpf-decompile
ip
$ echo '4,40 0 0 12,21 0 1 2048,6 0 0 65535,6 0 0 0' | bpf-decompile --raw
ether[12:2] = 0x800
```

## Input formats

The same program, `ip`, in each accepted form:

| Format | Example |
| --- | --- |
| `ddd` (`tcpdump -ddd`) | `4`, then one `40 0 0 12` line per instruction |
| `ddd`, one line (iptables `-m bpf`) | `4,40 0 0 12,21 0 1 2048,6 0 0 65535,6 0 0 0` |
| `dd` (`tcpdump -dd`) | `{ 0x28, 0, 0, 0x0000000c },` ... |
| `asm` (`tcpdump -d`) | `(000) ldh      [12]` ... |
| `raw` | bytes of a `struct sock_filter[]` |
| `hex` | `280000000c000000150000010008000006000000ffff00000600000000000000` |

`raw` and `hex` are in the byte order of the machine that produced them;
pass `byteorder="big"` for big-endian dumps.

## Link types

Bytecode does not record the link-layer header it was compiled for, and
every offset depends on it, so the caller states it. Ethernet (`EN10MB`) is
built in. Other types are described with a `LinkType` and passed as
`linktype=`; see [docs/primitives.md](docs/primitives.md).

## Limitations

- **Equivalent, not identical.** The result accepts the same packets as the
  program; it is not necessarily the text that was compiled. `len > 100`
  comes back as `greater 101`, `ip and tcp` as `ip proto 6`.
- **Truncated packets.** A cBPF program rejects a packet as soon as it reads
  past its end. `decompile_raw` keeps every load and the order of the tests,
  so its text agrees with the program there too, as long as it is compiled
  without libpcap's optimizer (`tcpdump -O`): the optimizer drops loads whose
  value cannot change the outcome. `decompile` may order tests differently
  and is only guaranteed for packets long enough for every load.
- **Verification is empirical.** `verify` runs both programs over packets
  built to follow every path of both; it is a strong test, not a proof.
- **Not recognized as primitives:** VLAN/MPLS/PPPoE encapsulation (later
  offsets shift), IPv6 extension-header chains, `ip broadcast`/`multicast`.
  These still decompile with `strict=False` or `decompile_raw`.
- **Readable, not minimal.** Long filters come back equivalent but not
  always in the shape they were written: `(tcp and A) or (udp and B)` can
  return as `(udp or A) and (tcp or B) and ...`.
- **Speed.** Typical filters take milliseconds. Programs of several hundred
  instructions (100 hosts or-ed together) take a few seconds in strict mode.

## Tests

`tests/` holds unit tests per module, an end-to-end corpus
(`tests/corpus.py`: filter, expected output), and stress tests
(`tests/test_complex.py`, marker `stress`):

- long hand-written filters with pinned output (`tests/complex_corpus.py`),
  optimized and unoptimized, on three link types;
- regular shapes scaled up: 100 hosts, 60 ports, 40 networks, and-of-ors,
  or-of-ands, nesting eight levels deep, a 562-instruction program in every
  input format;
- 222 randomly generated filters (`tests/generators.py`, fixed seeds).

Every case is compiled by libpcap, decompiled, compiled again and compared
with the original on generated packets.

## Releasing

CI (`.github/workflows/ci.yml`) runs ruff and the full test suite on Python
3.10 to 3.14 for every push to `main` and every pull request.

Releases are cut by hand with the `Release` workflow:

```console
$ gh workflow run release.yml -f bump=patch    # or minor, major, none
```

It bumps the version in `pyproject.toml`, adds a section to
[`CHANGELOG.md`](CHANGELOG.md) listing the commits since the previous tag,
commits and tags that as `vX.Y.Z` on `main`, then publishes the build to PyPI
(trusted publishing, environment `pypi`) and as a GitHub release.
`bump=none` releases the version already in `pyproject.toml`.

## How it works

Symbolic execution turns the program into a decision DAG; the raw form is
that DAG restructured into `and`/`or`/`not`. For the high-level form,
tests that can no longer succeed are pruned, candidate primitives are
proposed from the constants in the program and compiled with libpcap, and a
boolean combination of them that is semantically equal to the program is
searched for. See
[docs/architecture.md](docs/architecture.md).
