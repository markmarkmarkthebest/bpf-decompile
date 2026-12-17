"""Filter corpus for the round-trip tests.

``STRICT`` maps a filter to what strict decompilation of its compiled form
must return. ``MIXED`` lists filters without a purely named form, with the
expected best-effort result.
"""

STRICT = {
    # Link layer.
    "ip": "ip",
    "ip6": "ip6",
    "arp": "arp",
    "rarp": "rarp",
    "ether proto 0x88cc": "ether proto 0x88cc",
    "ether src aa:bb:cc:dd:ee:ff": "ether src aa:bb:cc:dd:ee:ff",
    "ether dst 01:02:03:04:05:06": "ether dst 01:02:03:04:05:06",
    "ether host 00:11:22:33:44:55": "ether host 00:11:22:33:44:55",
    "ether dst 01:02:03:04:05:06 or ether src 01:02:03:04:05:06": "ether host 01:02:03:04:05:06",
    "ether broadcast": "ether broadcast",
    "ether multicast": "ether multicast",
    # Protocols.
    "tcp": "tcp",
    "udp": "udp",
    "icmp": "icmp",
    "icmp6": "icmp6",
    "igmp": "igmp",
    "sctp": "sctp",
    "ip proto 47": "ip proto 47",
    "ip and tcp": "ip proto 6",
    "ip6 and tcp": "ip6 proto 6",
    "tcp or udp or icmp": "tcp or udp or icmp",
    "icmp or icmp6": "icmp or icmp6",
    "not tcp": "not tcp",
    "not (ip or arp)": "not ip and not arp",
    "not arp and not icmp": "not arp and not icmp",
    # Addresses.
    "host 1.2.3.4": "host 1.2.3.4",
    "src host 1.2.3.4": "src host 1.2.3.4",
    "dst host 1.2.3.4": "dst host 1.2.3.4",
    "ip host 1.2.3.4": "ip host 1.2.3.4",
    "arp host 1.2.3.4": "arp host 1.2.3.4",
    "not host 10.0.0.1": "not host 10.0.0.1",
    "net 10.0.0.0/8": "net 10.0.0.0/8",
    "dst net 172.16.0.0/12": "dst net 172.16.0.0/12",
    "net 192.168.1.0 mask 255.255.255.0": "net 192.168.1.0/24",
    "ip and not net 10.0.0.0/8": "ip and not net 10.0.0.0/8",
    "host 10.0.0.1 or host 10.0.0.2 or host 10.0.0.3": (
        "host 10.0.0.1 or host 10.0.0.2 or host 10.0.0.3"
    ),
    "ip6 host ::1": "host ::1",
    "ip6 src host fe80::1": "src host fe80::1",
    "ip6 net 2001:db8::/32": "net 2001:db8::/32",
    # Ports.
    "port 53": "port 53",
    "src port 1234": "src port 1234",
    "tcp port 80": "tcp port 80",
    "udp dst port 53": "udp dst port 53",
    "sctp port 5060": "sctp port 5060",
    "not port 22": "not port 22",
    "portrange 6000-6010": "portrange 6000-6010",
    "tcp portrange 1-1023": "tcp portrange 1-1023",
    "tcp dst portrange 8000-8080": "tcp dst portrange 8000-8080",
    "udp port 67 or udp port 68": "udp port 67 or udp port 68",
    "tcp port 80 or tcp port 443 or udp port 53": "tcp port 80 or udp port 53 or tcp port 443",
    # Length.
    "less 64": "less 64",
    "greater 1500": "greater 1500",
    "len > 100": "greater 101",
    "greater 100 and less 200": "less 200 and greater 100",
    # Combinations.
    "udp and not port 53": "udp and not port 53",
    "ip6 and udp port 53": "udp port 53 and ip6",
    "portrange 10-20 and ip": "ip and portrange 10-20",
    "tcp and not (port 22 or port 23)": "tcp and not port 22 and not port 23",
    "src host 10.1.1.1 and tcp dst port 22": "src host 10.1.1.1 and tcp dst port 22",
    "udp dst port 53 and dst host 8.8.8.8": "dst host 8.8.8.8 and udp dst port 53",
    "src net 192.168.0.0/16 and dst port 443": "dst port 443 and src net 192.168.0.0/16",
    "ether host 00:11:22:33:44:55 and not ip6": "ether host 00:11:22:33:44:55 and not ip6",
    "host 10.0.0.1 and (port 80 or port 8080)": "host 10.0.0.1 and (port 80 or port 8080)",
    "host 10.0.0.1 and not (port 22 or port 3389) and tcp": (
        "host 10.0.0.1 and tcp and not port 22 and not port 3389"
    ),
    "(tcp or udp) and (port 80 or port 443) and not host 10.0.0.1": (
        "(tcp or udp) and (port 80 or port 443) and not host 10.0.0.1"
    ),
    "(host 1.2.3.4 and port 80) or (host 5.6.7.8 and port 443)": (
        "(port 80 and host 1.2.3.4) or (port 443 and host 5.6.7.8)"
    ),
    "(src net 10.0.0.0/8 and dst net 172.16.0.0/12) or icmp": (
        "icmp or (src net 10.0.0.0/8 and dst net 172.16.0.0/12)"
    ),
    "tcp and (host 1.1.1.1 or host 2.2.2.2) and not port 22 and greater 100": (
        "greater 100 and tcp and not port 22 and (host 1.1.1.1 or host 2.2.2.2)"
    ),
}

MIXED = {
    "tcp[13] & 2 != 0": "tcp[13] & 2 != 0",
    "tcp[tcpflags] & (tcp-syn|tcp-ack) = tcp-syn": "tcp[13] & 0x12 = 2",
    "ip and (tcp[tcpflags] & (tcp-syn|tcp-fin) != 0)": "tcp[13] & 3 != 0",
    "icmp[icmptype] = icmp-echo or icmp6": "icmp6 or icmp[0] = 8",
    "ip[8] < 5": "ip[8] < 5",
    "ip[2:2] - ((ip[0]&0xf)<<2) > 40": "ip[2:2] - ((ip[0] & 0xf) << 2) > 0x28",
    "udp[8:2] = 0x1234 and port 53": "port 53 and udp[8:2] = 0x1234",
    "ether[0:4] = 0xdeadbeef": "ether[0:4] = 0xdeadbeef",
    "not ether[100] = 5": "not ether[100] = 5",
    "ether[100] = 1 or len <= 50": "less 50 or ether[100] = 1",
    "ether[6] = ether[7]": "ether[6] = ether[7]",
    "vlan and ip": (
        "ether[16:2] = 0x800 and (ether proto 0x8100 or ether proto 0x88a8 or ether proto 0x9100)"
    ),
}
