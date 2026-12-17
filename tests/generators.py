"""Deterministic generators of random pcap filter expressions."""

from __future__ import annotations

import random

NAMED = [
    "ip", "ip6", "arp", "tcp", "udp", "icmp", "icmp6", "sctp", "igmp",
    "host 10.0.0.1", "host 10.0.0.2", "src host 192.168.1.1", "dst host 192.168.1.2",
    "net 10.0.0.0/8", "src net 172.16.0.0/12", "dst net 192.168.0.0/16",
    "host 2001:db8::1", "src net 2001:db8::/32", "ip6 dst host fe80::1",
    "port 22", "port 53", "port 80", "src port 1234", "dst port 443",
    "tcp port 8080", "udp port 123", "tcp dst port 25", "udp src port 68",
    "portrange 1000-2000", "tcp portrange 1-1023", "udp dst portrange 5000-5100",
    "ether host 00:11:22:33:44:55", "ether src aa:bb:cc:dd:ee:ff", "ether dst 01:02:03:04:05:06",
    "ether broadcast", "ether multicast", "ether proto 0x88cc",
    "ip proto 47", "ip6 proto 17",
    "less 128", "greater 512",
]  # fmt: skip

BYTES = [
    "tcp[13] & 2 != 0", "tcp[13] = 18", "tcp[tcpflags] & (tcp-syn|tcp-fin) != 0",
    "ip[8] < 10", "ip[0] & 0xf > 5", "ip[2:2] > 576", "ip[6:2] & 0x1fff = 0",
    "udp[8:2] = 0x1234", "icmp[icmptype] = icmp-echo", "ip6[6] = 58",
    "ether[0] & 1 = 0", "ether[20:4] = 0xdeadbeef", "ether[100] > 7",
    "len > 1000", "len <= 60", "ip[2:2] - ((ip[0] & 0xf) << 2) > 20",
    "ether[6] = ether[7]", "arp[6:2] = 1",
]  # fmt: skip


def random_filter(rng: random.Random, pool: list[str], depth: int, width: int = 4) -> str:
    """Build a random and/or/not tree over ``pool``, fully parenthesized."""
    if depth == 0 or rng.random() < 0.25:
        text = rng.choice(pool)
        return f"not {_wrap(text)}" if rng.random() < 0.2 else text
    operator = rng.choice((" and ", " or "))
    count = rng.randint(2, width)
    parts = [f"({random_filter(rng, pool, depth - 1, width)})" for _ in range(count)]
    text = operator.join(parts)
    return f"not ({text})" if rng.random() < 0.15 else text


def _wrap(text: str) -> str:
    return f"({text})" if " " in text and "[" in text else text
