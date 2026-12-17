"""Link types are pluggable: the same pipeline works for other headers."""

import pcapy
import pytest

from bpf_decompile import (
    EN10MB,
    LINKTYPES,
    LinkType,
    VerificationError,
    compile_filter,
    decompile,
    decompile_raw,
)

LINUX_SLL = LinkType(
    name="linux_sll",
    dlt=pcapy.DLT_LINUX_SLL,
    accessor="link",
    header_len=16,
    ethertype_offset=14,
)
RAW_IP = LinkType(name="raw", dlt=pcapy.DLT_RAW, accessor="link", header_len=0)

FILTERS = {
    "tcp port 80": "tcp port 80",
    "host 1.2.3.4": "host 1.2.3.4",
    "udp and not port 53": "udp and not port 53",
    "ip6 and not icmp6": "ip6 and not icmp6",
    "src net 10.0.0.0/8 and tcp dst port 443": "src net 10.0.0.0/8 and tcp dst port 443",
    "tcp[13] & 2 != 0": "tcp[13] & 2 != 0",
}


def test_ethernet_is_the_registered_default():
    assert LINKTYPES == {"en10mb": EN10MB}
    assert EN10MB.dlt == pcapy.DLT_EN10MB
    assert EN10MB.accessor == "ether"
    assert EN10MB.header_len == 14


@pytest.mark.parametrize("linktype", [LINUX_SLL, RAW_IP], ids=["linux_sll", "raw"])
@pytest.mark.parametrize(("expression", "expected"), FILTERS.items(), ids=list(FILTERS))
def test_custom_link_types(linktype, expression, expected):
    program = compile_filter(expression, linktype.dlt)
    assert decompile(program, linktype, strict=False, verify=True) == expected
    raw = decompile_raw(program, linktype, verify=True)
    assert "link[" in raw
    assert "ether[" not in raw


def test_offsets_depend_on_the_link_type():
    assert decompile_raw(compile_filter("arp", LINUX_SLL.dlt), LINUX_SLL) == "link[14:2] = 0x806"
    assert decompile_raw(compile_filter("arp")) == "ether[12:2] = 0x806"


def test_reading_a_program_with_the_wrong_link_type_does_not_lift():
    program = compile_filter("tcp port 80", LINUX_SLL.dlt)
    assert decompile(program, LINUX_SLL) == "tcp port 80"
    # Read as Ethernet, the same offsets mean nothing in particular.
    assert decompile(program, EN10MB, strict=False) != "tcp port 80"


def test_a_protocol_keyword_is_not_a_packet_accessor():
    # "ip[...]" implies an IPv4 check, so it cannot stand for raw packet
    # bytes; verification exposes the mistake.
    wrong = LinkType(name="wrong", dlt=pcapy.DLT_RAW, accessor="ip", header_len=0)
    with pytest.raises(VerificationError):
        decompile_raw(compile_filter("tcp port 80", wrong.dlt), wrong, verify=True)
