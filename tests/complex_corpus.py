"""Long, hand-written filters and their pinned decompilation.

``STRICT`` filters lift to named primitives; ``MIXED`` ones need byte-level
tests and are decompiled with ``strict=False``. Every expected string was
verified against the compiled filter when it was recorded.
"""

STRICT = {
    "(tcp dst port 80 or tcp dst port 443 or tcp dst port 8080) and (src net 10.0.0.0/8 or src net 172.16.0.0/12 or src net 192.168.0.0/16) and not dst host 10.0.0.1": (
        "not dst host 10.0.0.1 and (tcp dst port 80 or tcp dst port 443 or tcp dst port 8080) and (src net 10.0.0.0/8 or src net 172.16.0.0/12 or src net 192.168.0.0/16)"
    ),
    "(tcp and (port 22 or port 23 or port 3389) and src net 10.0.0.0/8) or (udp and (port 53 or port 123) and not src net 10.0.0.0/8) or icmp or arp": (
        "arp or icmp or ((udp or port 22 or port 23 or port 3389) and (udp or src net 10.0.0.0/8) and (tcp or port 53 or port 123) and (tcp or not src net 10.0.0.0/8))"
    ),
    "not (host 10.0.0.1 or host 10.0.0.2) and not (port 22 or port 23) and (tcp or udp) and greater 64 and less 1500": (
        "less 1500 and greater 64 and not port 22 and not port 23 and not host 10.0.0.1 and not host 10.0.0.2 and (tcp or udp)"
    ),
    "(ip6 and (tcp port 80 or udp port 53) and src net 2001:db8::/32) or (ip and (tcp port 80 or udp port 53) and src net 10.0.0.0/8)": (
        "(src net 10.0.0.0/8 or src net 2001:db8::/32) and (tcp port 80 or udp port 53)"
    ),
    "ether src 00:11:22:33:44:55 and (ip or ip6) and not (tcp port 22) and (host 1.2.3.4 or host 2001:db8::1)": (
        "(ip host 1.2.3.4 or host 2001:db8::1) and ether src 00:11:22:33:44:55 and (not tcp or not port 22)"
    ),
    "(src host 10.0.0.1 and dst host 10.0.0.2 and tcp src port 1234 and tcp dst port 80) or (src host 10.0.0.2 and dst host 10.0.0.1 and tcp src port 80 and tcp dst port 1234)": (
        "port 1234 and host 10.0.0.1 and host 10.0.0.2 and (dst host 10.0.0.1 or tcp dst port 80) and (dst host 10.0.0.2 or tcp src port 80)"
    ),
    "tcp portrange 1-1023 and not (port 22 or port 80 or port 443) and (net 10.0.0.0/8 or net 192.168.0.0/16) and not ether broadcast": (
        "tcp portrange 1-1023 and not port 22 and not port 80 and not port 443 and not ether broadcast and (net 10.0.0.0/8 or net 192.168.0.0/16)"
    ),
    "not arp and not rarp and not icmp and not icmp6 and not igmp and not (udp port 67 or udp port 68) and not (tcp port 22) and not ether multicast": (
        "not arp and not icmp and not igmp and not rarp and not icmp6 and not ether multicast and not tcp port 22 and not udp port 67 and not udp port 68"
    ),
    "ip6 and (tcp or udp) and not (port 53 or port 123) and (src net 2001:db8::/32 or dst net 2001:db8::/32)": (
        "net 2001:db8::/32 and not port 53 and not port 123 and (tcp or udp)"
    ),
    "(arp or rarp) and ether src 00:11:22:33:44:55 and not ether broadcast": (
        "ether src 00:11:22:33:44:55 and not ether broadcast and (arp or rarp)"
    ),
    "(icmp or icmp6 or igmp) and not host 10.0.0.1 and less 256": (
        "less 256 and not host 10.0.0.1 and (icmp or igmp or icmp6)"
    ),
    "tcp and ((src portrange 1024-65535 and dst port 443) or (src port 443 and dst portrange 1024-65535)) and net 10.0.0.0/8": (
        "tcp port 443 and net 10.0.0.0/8 and portrange 1024-65535"
    ),
    "not (tcp port 80 or tcp port 443) and not (udp port 53) and ip and not net 192.168.0.0/16 and not net 10.0.0.0/8": (
        "ip and not net 10.0.0.0/8 and not net 192.168.0.0/16 and not tcp port 80 and not udp port 53 and not tcp port 443"
    ),
    "(ether dst 01:00:5e:00:00:01 or ether broadcast) and (igmp or udp port 5353 or udp port 1900)": (
        "(ether broadcast or ether dst 01:00:5e:00:00:01) and (igmp or udp port 1900 or udp port 5353)"
    ),
    "(net 10.0.0.0/8 and not net 10.1.0.0/16 and not host 10.2.3.4) and (tcp port 5432 or tcp port 3306 or tcp port 6379 or tcp port 27017) and greater 60": (
        "net 10.0.0.0/8 and (tcp port 3306 or tcp port 5432 or tcp port 6379 or tcp port 27017) and greater 60 and not host 10.2.3.4 and not net 10.1.0.0/16"
    ),
    "(udp and (dst port 53 or dst port 5353) and not src net 10.0.0.0/8) or (tcp dst port 853 and not src net 10.0.0.0/8) or (ip6 and udp dst port 53)": (
        "not src net 10.0.0.0/8 and (tcp dst port 853 or udp dst port 53 or udp dst port 5353)"
    ),
}

MIXED = {
    "ip and tcp and tcp[tcpflags] & (tcp-syn|tcp-fin|tcp-rst) != 0 and not src net 192.168.0.0/16 and (dst port 80 or dst port 443)": (
        "not src net 192.168.0.0/16 and tcp[13] & 7 != 0 and (dst port 80 or dst port 443)"
    ),
    "icmp[icmptype] = icmp-echo or icmp[icmptype] = icmp-echoreply or (icmp6 and ip6[40] = 128) or (udp port 53 and udp[10] & 0x80 = 0)": (
        "icmp[0] = 0 or icmp[0] = 8 or (port 53 and udp[10] & 0x80 = 0) or (icmp6 and ip6[40] = 0x80)"
    ),
    "ip[0] & 0xf > 5 and ip[2:2] > 1000 and (ip[6:2] & 0x1fff = 0) and tcp[((tcp[12] & 0xf0) >> 2):4] = 0x47455420": (
        "tcp and ip[0] & 0xf > 5 and ip[2:2] > 0x3e8 and ip[6:2] & 0x1fff = 0 and ether[(((ether[((ether[14] & 0xf) << 2) + 26] & 0xf0) >> 2) + ((ether[14] & 0xf) << 2)) + 14:4] = 0x47455420"
    ),
    "(vlan and ip and tcp port 80) or (ip and udp port 4789)": (
        "ether[16:2] = 0x800 and ether[24:2] & 0x1fff = 0 and (ether proto 0x8100 or ether proto 0x88a8 or ether proto 0x9100 or ether[27] = 0x11) and (ether[27] = 6 or ether[27] = 0x11) and (ether[27] = 0x11 or ether[((ether[18] & 0xf) << 2) + 18:2] = 0x50 or ether[((ether[18] & 0xf) << 2) + 20:2] = 0x50) and (ether[27] = 6 or ether[((ether[18] & 0xf) << 2) + 18:2] = 0x12b5 or ether[((ether[18] & 0xf) << 2) + 20:2] = 0x12b5)"
    ),
    "ether[0] & 1 = 0 and ip and not ip[9] = 1 and ip[8] > 1 and (ip[12:4] & 0xffff0000 = 0x0a000000 or ip[16:4] & 0xffff0000 = 0x0a000000)": (
        "net 10.0.0.0/16 and not icmp and not ether multicast and ip[8] > 1"
    ),
    "(tcp[13] = 2 or tcp[13] = 18) and (dst portrange 8000-8999 or src portrange 8000-8999) and not net 127.0.0.0/8 and len <= 128": (
        "less 128 and portrange 8000-8999 and not net 127.0.0.0/8 and (tcp[13] = 2 or tcp[13] = 0x12)"
    ),
    "(ip proto 47 or ip proto 50 or ip proto 51 or ip proto 89) and (src net 10.0.0.0/8 and dst net 10.0.0.0/8) and ip[8] >= 2": (
        "dst net 10.0.0.0/8 and src net 10.0.0.0/8 and ip[8] >= 2 and (ip proto 47 or ip proto 50 or ip proto 51 or ip proto 89)"
    ),
    "tcp port 443 and (tcp[((tcp[12] & 0xf0) >> 2)] = 0x16) and (tcp[((tcp[12] & 0xf0) >> 2) + 5] = 1) and not net 10.0.0.0/8": (
        "tcp port 443 and ip and not net 10.0.0.0/8 and ether[(((ether[((ether[14] & 0xf) << 2) + 26] & 0xf0) >> 2) + ((ether[14] & 0xf) << 2)) + 14] = 0x16 and ether[((((ether[((ether[14] & 0xf) << 2) + 26] & 0xf0) >> 2) + 5) + ((ether[14] & 0xf) << 2)) + 14] = 1"
    ),
    "udp port 53 and (udp[10] & 0x80 = 0) and (udp[12:2] = 1) and not (src host 8.8.8.8 or src host 1.1.1.1) and len < 512": (
        "less 511 and port 53 and not src host 1.1.1.1 and not src host 8.8.8.8 and udp[12:2] = 1 and udp[10] & 0x80 = 0"
    ),
    "(ip[6:2] & 0x3fff != 0) and not (icmp or igmp) and (ip[12:4] = ip[16:4] or ip[8] = 1 or ip[1] & 0xfc = 0xb8)": (
        "not icmp and not igmp and ip[6:2] & 0x3fff != 0 and (ip[8] = 1 or ip[12:4] = ip[16:4] or ip[1] & 0xfc = 0xb8)"
    ),
}
