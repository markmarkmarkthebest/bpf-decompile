"""Proposing candidate pcap primitives for a program.

The lifter never trusts this module to be right: every candidate proposed
here is compiled with libpcap and compared semantically with the program
being decompiled. A wrong or irrelevant candidate is simply never used, so
adding a primitive only takes one more string generated at the right moment.

Candidates come in three levels:

``PRIMITIVE``
    Named primitives: ``ip``, ``tcp port 80``, ``src host 10.0.0.1``...
``ACCESSOR``
    Protocol-relative byte tests: ``tcp[13] & 0x2 != 0``, ``ip[8] = 1``.
``RAW``
    Link-layer byte tests: ``ether[12:2] = 0x800``.

Strict decompilation only uses the first level.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from itertools import islice, product

from .linktypes import LinkType
from .render import render_cmp
from .symbolic import BinOp, Cmp, Const, Expr, Len, Load, Node, iter_nodes, loads_in

PRIMITIVE, ACCESSOR, RAW = 0, 1, 2

_ETHERTYPES = {0x0800: "ip", 0x86DD: "ip6", 0x0806: "arp", 0x8035: "rarp"}
_IP_PROTOCOLS = {1: "icmp", 2: "igmp", 6: "tcp", 17: "udp", 132: "sctp"}
_IP6_PROTOCOLS = {6: "tcp", 17: "udp", 58: "icmp6", 132: "sctp"}
_PORT_PROTOCOLS = ("", "tcp ", "udp ", "sctp ")
_DIRECTIONS = ("", "src ", "dst ")
_TRANSPORT_ACCESSORS = ("tcp", "udp", "icmp", "sctp", "igmp")

#: Upper bound on address combinations tried for multi-word fields.
_MAX_COMBINATIONS = 64
#: Upper bound on port ranges proposed per protocol and direction.
_MAX_RANGES = 128


@dataclass(frozen=True)
class Candidate:
    """A pcap filter fragment that may describe part of a program.

    Attributes:
        text: The filter fragment.
        level: ``PRIMITIVE``, ``ACCESSOR`` or ``RAW``.
        rank: Preference among candidates of one level; lower is better.
    """

    text: str
    level: int
    rank: int = 0

    @property
    def sort_key(self) -> tuple[int, int, int, str]:
        """Ordering key: most preferred candidate first."""
        return (self.level, self.rank, len(self.text), self.text)


def generate(dag: Node, linktype: LinkType) -> list[Candidate]:
    """Propose candidates for the comparisons found in a decision DAG.

    Returns:
        Distinct candidates, most preferred first.
    """
    cmps = list(dict.fromkeys(node.cond for node in iter_nodes(dag)))
    found: dict[str, Candidate] = {}
    generators = (_protocols, _ipv4_addresses, _ipv6_addresses, _ports, _macs, _lengths,
                  _accessors, _raw)  # fmt: skip
    for generator in generators:
        for candidate in generator(cmps, linktype):
            current = found.get(candidate.text)
            if current is None or candidate.sort_key < current.sort_key:
                found[candidate.text] = candidate
    return sorted(found.values(), key=lambda candidate: candidate.sort_key)


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------


def _masked(expr: Expr) -> tuple[Expr, int | None]:
    """Split ``value & mask`` into ``(value, mask)``; mask is None if absent."""
    if isinstance(expr, BinOp) and expr.op == "&" and isinstance(expr.right, Const):
        return expr.left, expr.right.value
    return expr, None


def _const_load(expr: Expr) -> tuple[int, int] | None:
    """Return ``(offset, size)`` for a load at a constant offset."""
    if isinstance(expr, Load) and isinstance(expr.offset, Const):
        return expr.offset.value, expr.size
    return None


def _ihl_offset(expr: Expr, linktype: LinkType) -> int | None:
    """Return ``n`` if ``expr`` is ``4 * IPv4-header-length + n``.

    That is the shape of every offset into the IPv4 payload.
    """
    extra = 0
    if isinstance(expr, BinOp) and expr.op == "+" and isinstance(expr.right, Const):
        expr, extra = expr.left, expr.right.value
    if not (isinstance(expr, BinOp) and expr.op == "<<" and expr.right == Const(2)):
        return None
    value, mask = _masked(expr.left)
    if mask == 0xF and _const_load(value) == (linktype.header_len, 1):
        return extra
    return None


def _constants(cmps: Iterable[Cmp]) -> Iterator[tuple[Cmp, int]]:
    """Yield the comparisons whose right-hand side is a constant."""
    for cmp in cmps:
        if isinstance(cmp.right, Const):
            yield cmp, cmp.right.value


# --------------------------------------------------------------------------
# Generators
# --------------------------------------------------------------------------


def _protocols(cmps: list[Cmp], linktype: LinkType) -> Iterator[Candidate]:
    net = linktype.header_len
    for cmp, value in _constants(cmps):
        if cmp.op != "==":
            continue
        load, mask = _masked(cmp.left)
        if mask == 0xF0 and _const_load(load) == (net, 1):
            # Without a protocol field in the link header, libpcap tells
            # IPv4 from IPv6 by the version nibble.
            if value in (0x40, 0x60):
                yield Candidate("ip" if value == 0x40 else "ip6", PRIMITIVE, 0)
            continue
        field = _const_load(cmp.left)
        if field is None:
            continue
        if linktype.ethertype_offset is not None and field == (linktype.ethertype_offset, 2):
            if value in _ETHERTYPES:
                yield Candidate(_ETHERTYPES[value], PRIMITIVE, 0)
            yield Candidate(f"{linktype.accessor} proto {value:#06x}", PRIMITIVE, 3)
        elif field == (net + 9, 1):
            if value in _IP_PROTOCOLS:
                yield Candidate(_IP_PROTOCOLS[value], PRIMITIVE, 0)
            yield Candidate(f"ip proto {value}", PRIMITIVE, 2)
        elif field in ((net + 6, 1), (net + 40, 1)):
            if value in _IP6_PROTOCOLS:
                yield Candidate(_IP6_PROTOCOLS[value], PRIMITIVE, 0)
            yield Candidate(f"ip6 proto {value}", PRIMITIVE, 2)


def _ipv4_addresses(cmps: list[Cmp], linktype: LinkType) -> Iterator[Candidate]:
    net = linktype.header_len
    # IPv4 source/destination and ARP sender/target protocol addresses.
    offsets = {net + 12, net + 16, net + 14, net + 24}
    for cmp, value in _constants(cmps):
        if cmp.op != "==":
            continue
        load, mask = _masked(cmp.left)
        field = _const_load(load)
        if field is None or field[1] != 4 or field[0] not in offsets:
            continue
        address = ipaddress.IPv4Address(value)
        if mask is None:
            for direction in _DIRECTIONS:
                yield Candidate(f"{direction}host {address}", PRIMITIVE, 0)
                yield Candidate(f"ip {direction}host {address}", PRIMITIVE, 1)
                yield Candidate(f"arp {direction}host {address}", PRIMITIVE, 2)
                yield Candidate(f"rarp {direction}host {address}", PRIMITIVE, 2)
            continue
        prefix = _prefix_length(mask, 32)
        target = f"{address}/{prefix}" if prefix is not None else (
            f"{address} mask {ipaddress.IPv4Address(mask)}"
        )  # fmt: skip
        for direction in _DIRECTIONS:
            yield Candidate(f"{direction}net {target}", PRIMITIVE, 0)
            yield Candidate(f"ip {direction}net {target}", PRIMITIVE, 1)
            yield Candidate(f"arp {direction}net {target}", PRIMITIVE, 2)
            yield Candidate(f"rarp {direction}net {target}", PRIMITIVE, 2)


def _prefix_length(mask: int, bits: int) -> int | None:
    """Return the prefix length of a contiguous netmask, else ``None``."""
    inverted = ~mask & ((1 << bits) - 1)
    if inverted & (inverted + 1):
        return None
    return bits - inverted.bit_length()


def _ipv6_addresses(cmps: list[Cmp], linktype: LinkType) -> Iterator[Candidate]:
    net = linktype.header_len
    # An IPv6 address is tested as four 32-bit words; collect, per word
    # position, the (value, mask) pairs seen for source or destination.
    words: list[list[tuple[int, int]]] = [[], [], [], []]
    for cmp, value in _constants(cmps):
        if cmp.op != "==":
            continue
        load, mask = _masked(cmp.left)
        field = _const_load(load)
        if field is None or field[1] != 4:
            continue
        for base in (net + 8, net + 24):
            index, remainder = divmod(field[0] - base, 4)
            if remainder == 0 and 0 <= index < 4:
                pair = (value, 0xFFFFFFFF if mask is None else mask)
                if pair not in words[index]:
                    words[index].append(pair)
    # Prefixes shorter than the full address only test the leading words.
    for length in (4, 3, 2, 1):
        if not all(words[:length]):
            continue
        for combination in islice(product(*words[:length]), _MAX_COMBINATIONS):
            value = mask = 0
            for word_value, word_mask in combination:
                value = (value << 32) | word_value
                mask = (mask << 32) | word_mask
            value <<= 32 * (4 - length)
            mask <<= 32 * (4 - length)
            prefix = _prefix_length(mask, 128)
            if prefix is None:
                continue
            address = ipaddress.IPv6Address(value)
            for direction in _DIRECTIONS:
                if prefix == 128:
                    yield Candidate(f"{direction}host {address}", PRIMITIVE, 0)
                    yield Candidate(f"ip6 {direction}host {address}", PRIMITIVE, 1)
                else:
                    yield Candidate(f"{direction}net {address}/{prefix}", PRIMITIVE, 0)
                    yield Candidate(f"ip6 {direction}net {address}/{prefix}", PRIMITIVE, 1)


def _is_port_field(expr: Expr, linktype: LinkType) -> bool:
    if not isinstance(expr, Load) or expr.size != 2:
        return False
    if _ihl_offset(expr.offset, linktype) in (linktype.header_len, linktype.header_len + 2):
        return True
    field = _const_load(expr)
    return field is not None and field[0] in (linktype.header_len + 40, linktype.header_len + 42)


def _ports(cmps: list[Cmp], linktype: LinkType) -> Iterator[Candidate]:
    exact: list[int] = []
    lows: list[int] = []
    highs: list[int] = []
    for cmp, value in _constants(cmps):
        if not _is_port_field(cmp.left, linktype):
            continue
        if cmp.op == "==":
            exact.append(value)
        elif cmp.op == ">=":
            lows.append(value)
        else:
            # "> hi" is how the upper end of a range is tested; libpcap may
            # also turn ">= lo" into "> lo - 1".
            highs.append(value)
            lows.append(value + 1)
    # Most likely pairs first: each lower bound with the nearest upper bound.
    ranges = []
    for low in lows:
        above = [high for high in highs if high >= low]
        if above:
            ranges.append((low, min(above)))
    ranges += [(low, 65535) for low in lows] + [(0, high) for high in highs]
    ranges += [(low, high) for low in lows for high in highs if low <= high]
    for protocol in _PORT_PROTOCOLS:
        for direction in _DIRECTIONS:
            rank = (1 if protocol else 0) + (1 if direction else 0)
            for port in dict.fromkeys(exact):
                yield Candidate(f"{protocol}{direction}port {port}", PRIMITIVE, rank)
            for low, high in islice(dict.fromkeys(ranges), _MAX_RANGES):
                yield Candidate(f"{protocol}{direction}portrange {low}-{high}", PRIMITIVE, rank)


def _macs(cmps: list[Cmp], linktype: LinkType) -> Iterator[Candidate]:
    fields = (("dst", linktype.dst_mac_offset), ("src", linktype.src_mac_offset))
    high: list[int] = []
    low: list[int] = []
    for cmp, value in _constants(cmps):
        field = _const_load(_masked(cmp.left)[0])
        if field is None:
            continue
        for _, base in fields:
            if base is None:
                continue
            if cmp.op == "==" and field == (base, 2):
                high.append(value)
            elif cmp.op == "==" and field == (base + 2, 4):
                low.append(value)
            elif field == (base, 1) and base == linktype.dst_mac_offset:
                yield Candidate(f"{linktype.accessor} multicast", PRIMITIVE, 0)
    pairs = product(dict.fromkeys(high), dict.fromkeys(low))
    for high_part, low_part in islice(pairs, _MAX_COMBINATIONS):
        raw = ((high_part << 32) | low_part).to_bytes(6, "big")
        mac = ":".join(f"{byte:02x}" for byte in raw)
        if mac == "ff:ff:ff:ff:ff:ff":
            yield Candidate(f"{linktype.accessor} broadcast", PRIMITIVE, 0)
        yield Candidate(f"{linktype.accessor} host {mac}", PRIMITIVE, 0)
        yield Candidate(f"{linktype.accessor} src {mac}", PRIMITIVE, 1)
        yield Candidate(f"{linktype.accessor} dst {mac}", PRIMITIVE, 1)


def _lengths(cmps: list[Cmp], linktype: LinkType) -> Iterator[Candidate]:
    for cmp, value in _constants(cmps):
        if not isinstance(cmp.left, Len):
            continue
        # "greater N" is len >= N and "less N" is len <= N.
        bounds = {">=": (value, value - 1), ">": (value + 1, value), "==": (value, value)}
        greater, less = bounds[cmp.op]
        if greater >= 0:
            yield Candidate(f"greater {greater}", PRIMITIVE, 0)
        if less >= 0:
            yield Candidate(f"less {less}", PRIMITIVE, 0)


def _accessors(cmps: list[Cmp], linktype: LinkType) -> Iterator[Candidate]:
    """Rewrite raw byte tests relative to a protocol header (``tcp[13]``...)."""
    net = linktype.header_len

    def renderer(protocol: str, transport: bool):
        def render_load(load: Load) -> str | None:
            if transport:
                offset = _ihl_offset(load.offset, linktype)
                offset = None if offset is None else offset - net
            else:
                field = _const_load(load)
                offset = None if field is None else field[0] - net
            if offset is None or offset < 0:
                return None
            return (
                f"{protocol}[{offset}]" if load.size == 1 else f"{protocol}[{offset}:{load.size}]"
            )

        return render_load

    for cmp in cmps:
        loads = {load for expr in cmp.exprs() for load in loads_in(expr)}
        outer = {
            load for load in loads
            if not any(load in loads_in(other.offset) for other in loads)
        }  # fmt: skip
        if not outer:
            continue
        if all(_ihl_offset(load.offset, linktype) is not None for load in outer):
            names, transport = _TRANSPORT_ACCESSORS, True
        elif all((_const_load(load) or (0, 0))[0] >= net for load in outer):
            names, transport = ("ip", "ip6", "arp"), False
        else:
            continue
        for name in names:
            for negated in (False, True):
                text = render_cmp(cmp, linktype, negated, renderer(name, transport))
                if f"{linktype.accessor}[" not in text:
                    yield Candidate(text, ACCESSOR, 0)


def _raw(cmps: list[Cmp], linktype: LinkType) -> Iterator[Candidate]:
    for cmp in cmps:
        yield Candidate(render_cmp(cmp, linktype), RAW, 0)
