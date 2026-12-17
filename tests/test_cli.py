import io
import subprocess
import sys

import pytest

from bpf_decompile import compile_filter, dump_asm, dump_dd, dump_ddd, dump_hex, dump_raw
from bpf_decompile.cli import EXIT_ERROR, EXIT_NOT_LIFTABLE, main

PROGRAM = compile_filter("udp and not port 53")
FLAGS = compile_filter("tcp[13] & 2 != 0")


@pytest.fixture
def run(monkeypatch, capsys):
    def invoke(*argv: str, stdin: bytes = b""):
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(stdin)))
        status = main(list(argv))
        captured = capsys.readouterr()
        return status, captured.out, captured.err

    return invoke


@pytest.mark.parametrize(
    ("data", "fmt"),
    [
        (dump_ddd(PROGRAM).encode(), "ddd"),
        (dump_ddd(PROGRAM, oneline=True).encode(), "ddd"),
        (dump_dd(PROGRAM).encode(), "dd"),
        (dump_asm(PROGRAM).encode(), "asm"),
        (dump_hex(PROGRAM).encode(), "hex"),
        (dump_raw(PROGRAM), "raw"),
    ],
)
def test_formats_from_stdin_and_file(run, tmp_path, data, fmt):
    assert run(stdin=data) == (0, "udp and not port 53\n", "")
    assert run("-", "--format", fmt, stdin=data) == (0, "udp and not port 53\n", "")
    path = tmp_path / "program"
    path.write_bytes(data)
    assert run(str(path)) == (0, "udp and not port 53\n", "")
    assert run("-f", fmt, str(path)) == (0, "udp and not port 53\n", "")


def test_big_endian_input(run):
    data = dump_raw(PROGRAM, "big")
    assert run("-f", "raw", "-b", "big", stdin=data)[:2] == (0, "udp and not port 53\n")
    assert run("-f", "raw", stdin=data)[0] == EXIT_ERROR


def test_raw_mode(run):
    status, out, err = run("--raw", stdin=dump_ddd(compile_filter("ip")).encode())
    assert (status, out, err) == (0, "ether[12:2] = 0x800\n", "")


def test_strict_failure_and_best_effort(run):
    data = dump_ddd(FLAGS).encode()
    status, out, err = run(stdin=data)
    assert status == EXIT_NOT_LIFTABLE
    assert out == ""
    assert "no high-level primitive for: tcp[13] & 2 != 0" in err
    assert "best effort: tcp[13] & 2 != 0" in err
    assert run("--best-effort", stdin=data) == (0, "tcp[13] & 2 != 0\n", "")
    assert run("-e", "--verify", stdin=data) == (0, "tcp[13] & 2 != 0\n", "")


def test_verify_flag(run):
    data = dump_ddd(PROGRAM).encode()
    assert run("--verify", stdin=data) == (0, "udp and not port 53\n", "")
    assert run("-c", "-r", stdin=data)[0] == 0


def test_linktype_flag(run):
    assert run("-l", "en10mb", stdin=dump_ddd(PROGRAM).encode())[0] == 0


def test_errors(run, tmp_path):
    status, out, err = run(stdin=b"not a program")
    assert (status, out) == (EXIT_ERROR, "")
    assert err.startswith("bpf-decompile: ")
    assert run(stdin=b"1,6 0 0 0")[0] == EXIT_ERROR  # rejects everything
    status, _, err = run(str(tmp_path / "missing"))
    assert status == EXIT_ERROR
    assert "missing" in err


def test_conflicting_and_unknown_options(run):
    with pytest.raises(SystemExit) as info:
        run("--raw", "--best-effort")
    assert info.value.code == 2
    with pytest.raises(SystemExit):
        run("--linktype", "token-ring")


def test_installed_entry_point():
    result = subprocess.run(
        [sys.executable, "-m", "bpf_decompile.cli", "--verify"],
        input=dump_ddd(compile_filter("tcp port 80")).encode(),
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0
    assert result.stdout == b"tcp port 80\n"
