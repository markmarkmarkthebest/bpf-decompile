# Recognized primitives

The lifter proposes a primitive when it sees a comparison on the field
listed below, then keeps it only if libpcap's own compilation of that
primitive fits the program. Offsets are for Ethernet (`L` = 14, the
link-layer header length).

## Named primitives (strict mode)

| Field tested | Proposed |
| --- | --- |
| EtherType, `ether[12:2] = k` | `ip`, `ip6`, `arp`, `rarp`, `ether proto k` |
| IP version nibble, `link[L] & 0xf0` (link types without a protocol field) | `ip`, `ip6` |
| IPv4 protocol, `ether[L+9] = p` | `tcp`, `udp`, `icmp`, `igmp`, `sctp`, `ip proto p` |
| IPv6 next header, `ether[L+6] = p` (or after a fragment header, `ether[L+40]`) | `tcp`, `udp`, `icmp6`, `sctp`, `ip6 proto p` |
| IPv4 source/destination, `ether[L+12:4]`, `ether[L+16:4]` | `[ip] [src\|dst] host A` |
| The same under a mask | `[ip] [src\|dst] net A/len` or `net A mask M` |
| ARP sender/target address, `ether[L+14:4]`, `ether[L+24:4]` | `[arp\|rarp] [src\|dst] host A`, `... net ...` |
| IPv6 source/destination, four words from `ether[L+8]` / `ether[L+24]` | `[ip6] [src\|dst] host A`, `[ip6] [src\|dst] net A/len` |
| Ports, `ether[4*IHL + L : 2]`, `+2`, and `ether[L+40:2]`, `ether[L+42:2]` for IPv6 | `[tcp\|udp\|sctp] [src\|dst] port N` |
| The same with `>=` / `>` | `[tcp\|udp\|sctp] [src\|dst] portrange A-B` |
| MAC addresses, `ether[0:2]`+`ether[2:4]`, `ether[6:2]`+`ether[8:4]` | `ether host M`, `ether src M`, `ether dst M`, `ether broadcast` |
| Group bit, `ether[0] & 1` | `ether multicast` |
| Packet length, `len` | `greater N`, `less N` |

Each can appear negated and combined with `and` / `or`.

## Byte tests (non-strict mode)

| Comparison | Proposed |
| --- | --- |
| Loads indexed by the IPv4 header length | `tcp[n]`, `udp[n]`, `icmp[n]`, `sctp[n]`, `igmp[n]` |
| Loads at a fixed offset behind the link-layer header | `ip[n]`, `ip6[n]`, `arp[n]` |
| Anything | `ether[n]` |

Sizes follow pcap syntax (`tcp[2:2]`), masks and arithmetic are kept
(`tcp[13] & 0x12 = 2`, `ip[2:2] - ((ip[0] & 0xf) << 2) > 0x28`).

## Adding a primitive

Add a generator in `src/bpf_decompile/candidates.py`, or extend one:

```python
def _my_primitive(cmps: list[Cmp], linktype: LinkType) -> Iterator[Candidate]:
    for cmp, value in _constants(cmps):
        if cmp.op == "==" and _const_load(cmp.left) == (linktype.header_len + 8, 1):
            yield Candidate(f"ip[8] = {value}", ACCESSOR)
```

and list it in `generate()`. Nothing else is needed: the candidate is
compiled by libpcap and used only where its meaning fits, so a generator
cannot make the decompiler produce a wrong filter, only miss a nicer one.
`rank` orders candidates of the same level (lower is preferred). Add the
filter to `tests/corpus.py` to pin the expected output.

## Adding a link type

Describe the header and pass it to the decompile functions:

```python
import pcapy
from bpf_decompile import LinkType, decompile

# Linux "cooked" capture, as produced by `tcpdump -i any`.
LINUX_SLL = LinkType(
    name="linux_sll",
    dlt=pcapy.DLT_LINUX_SLL,
    accessor="link",
    header_len=16,
    ethertype_offset=14,
)
# No link-layer header at all (tun devices).
RAW_IP = LinkType(name="raw", dlt=pcapy.DLT_RAW, accessor="link", header_len=0)

decompile(program, linktype=LINUX_SLL)
```

| Field | Meaning |
| --- | --- |
| `dlt` | libpcap `DLT_*` number used to compile candidates and to verify |
| `accessor` | pcap keyword that indexes from the first byte of the packet |
| `header_len` | offset of the network-layer header |
| `ethertype_offset`, `dst_mac_offset`, `src_mac_offset` | optional field offsets; `None` if the header has no such field |

Use `link` as the accessor unless the link type has its own keyword, as
Ethernet does with `ether`. Do not use a protocol keyword such as `ip`: it
adds a protocol check of its own, so `ip[40:2]` is not "bytes 40-41 of the
packet". Running with `verify=True` exposes that kind of mistake.

Register the link type in `linktypes.LINKTYPES` to make it selectable with
`bpf-decompile --linktype`. Only Ethernet is built in; the two definitions
above are exercised by `tests/test_linktypes.py`. Headers of variable length
(802.11, radiotap) do not fit this description.
