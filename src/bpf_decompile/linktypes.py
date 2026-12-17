"""Link-layer types.

cBPF bytecode does not record which link-layer header it was compiled for,
yet every packet offset depends on it. A :class:`LinkType` bundles what the
decompiler needs to know about one header type:

* the libpcap ``DLT_*`` number, used to recompile filters,
* the name of the pcap accessor for raw link-layer bytes (``ether[...]``),
* field layouts, used to propose high-level primitives (see
  :mod:`bpf_decompile.candidates`).

To support another link type, create a :class:`LinkType` describing it and
pass it as ``linktype=`` to the decompile functions.
"""

from __future__ import annotations

from dataclasses import dataclass

import pcapy


@dataclass(frozen=True)
class LinkType:
    """Description of a link-layer header.

    Attributes:
        name: Short name, used on the command line.
        dlt: libpcap ``DLT_*`` value.
        accessor: pcap keyword that indexes from the start of the packet.
        header_len: Length of the link-layer header, i.e. the offset of the
            network-layer header.
        ethertype_offset: Offset of the 2-byte protocol field, or ``None``.
        dst_mac_offset: Offset of the 6-byte destination MAC, or ``None``.
        src_mac_offset: Offset of the 6-byte source MAC, or ``None``.
    """

    name: str
    dlt: int
    accessor: str
    header_len: int
    ethertype_offset: int | None = None
    dst_mac_offset: int | None = None
    src_mac_offset: int | None = None


#: Ethernet (``DLT_EN10MB``), the default.
EN10MB = LinkType(
    name="en10mb",
    dlt=pcapy.DLT_EN10MB,
    accessor="ether",
    header_len=14,
    ethertype_offset=12,
    dst_mac_offset=0,
    src_mac_offset=6,
)

#: Link types selectable by name.
LINKTYPES: dict[str, LinkType] = {EN10MB.name: EN10MB}
