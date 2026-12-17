"""Shared fixtures: a known program in every serialization."""

import pytest

from bpf_decompile import Program

# `tcpdump -d 'ip and tcp dst port 80'` on Ethernet.
TUPLES = [
    (0x28, 0, 0, 12),
    (0x15, 0, 8, 0x0800),
    (0x30, 0, 0, 23),
    (0x15, 0, 6, 6),
    (0x28, 0, 0, 20),
    (0x45, 4, 0, 0x1FFF),
    (0xB1, 0, 0, 14),
    (0x48, 0, 0, 16),
    (0x15, 0, 1, 80),
    (0x06, 0, 0, 262144),
    (0x06, 0, 0, 0),
]

ASM = """\
(000) ldh      [12]
(001) jeq      #0x800           jt 2	jf 10
(002) ldb      [23]
(003) jeq      #0x6             jt 4	jf 10
(004) ldh      [20]
(005) jset     #0x1fff          jt 10	jf 6
(006) ldxb     4*([14]&0xf)
(007) ldh      [x + 16]
(008) jeq      #0x50            jt 9	jf 10
(009) ret      #262144
(010) ret      #0
"""

DD = """\
{ 0x28, 0, 0, 0x0000000c },
{ 0x15, 0, 8, 0x00000800 },
{ 0x30, 0, 0, 0x00000017 },
{ 0x15, 0, 6, 0x00000006 },
{ 0x28, 0, 0, 0x00000014 },
{ 0x45, 4, 0, 0x00001fff },
{ 0xb1, 0, 0, 0x0000000e },
{ 0x48, 0, 0, 0x00000010 },
{ 0x15, 0, 1, 0x00000050 },
{ 0x6, 0, 0, 0x00040000 },
{ 0x6, 0, 0, 0x00000000 },
"""

DDD = """\
11
40 0 0 12
21 0 8 2048
48 0 0 23
21 0 6 6
40 0 0 20
69 4 0 8191
177 0 0 14
72 0 0 16
21 0 1 80
6 0 0 262144
6 0 0 0
"""


@pytest.fixture
def program() -> Program:
    return Program.from_tuples(TUPLES)


def ethernet(ethertype: int, payload: bytes = b"") -> bytes:
    """Build an Ethernet frame with zeroed addresses."""
    return bytes(12) + ethertype.to_bytes(2, "big") + payload


def ipv4(protocol: int, payload: bytes = b"", src: bytes = bytes(4), dst: bytes = bytes(4),
         fragment: int = 0, ihl: int = 5) -> bytes:  # fmt: skip
    """Build an Ethernet frame carrying an IPv4 packet."""
    header = bytearray(ihl * 4)
    header[0] = 0x40 | ihl
    header[6:8] = fragment.to_bytes(2, "big")
    header[9] = protocol
    header[12:16] = src
    header[16:20] = dst
    return ethernet(0x0800, bytes(header) + payload)


def ports(src: int, dst: int) -> bytes:
    """Build the first bytes of a TCP/UDP header."""
    return src.to_bytes(2, "big") + dst.to_bytes(2, "big") + bytes(16)
