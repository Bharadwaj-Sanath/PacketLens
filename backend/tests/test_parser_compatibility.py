from pathlib import Path
import ipaddress
import struct

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Dot1Q, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from backend.app.analysis.conversation_engine import build_conversations
from backend.app.analysis.device_profiler import (
    build_device_profiles,
    classify_endpoint,
)
from backend.app.parser.pcap_parser import parse_capture


def test_arp_only_capture_is_analyzed(tmp_path: Path) -> None:
    capture_path = tmp_path / "arp.pcap"
    wrpcap(
        str(capture_path),
        [
            Ether(dst="ff:ff:ff:ff:ff:ff")
            / ARP(psrc="192.0.2.1", pdst="192.0.2.10", op=1),
            Ether(dst="ff:ff:ff:ff:ff:ff")
            / ARP(psrc="192.0.2.1", pdst="192.0.2.11", op=1),
        ],
    )

    result = parse_capture(str(capture_path))

    assert result.frame_breakdown == {"ARP": 2}
    assert [packet.protocol for packet in result.packets] == ["ARP", "ARP"]
    assert [packet.arp_operation for packet in result.packets] == [1, 1]


def test_pppoe_encapsulated_sip_is_decoded(tmp_path: Path) -> None:
    capture_path = tmp_path / "sip-pppoe.pcap"
    inner_ip = bytes(
        IP(src="192.0.2.10", dst="198.51.100.20")
        / UDP(sport=5060, dport=5060)
        / Raw(load=b"INVITE sip:test@example.invalid SIP/2.0\r\n\r\n")
    )
    pppoe = b"\x11\x00\x00\x01" + struct.pack("!H", len(inner_ip) + 2)
    frame = (
        Ether(type=0x8864)
        / Raw(load=pppoe + b"\x00\x21" + inner_ip)
    )
    wrpcap(str(capture_path), [frame])

    result = parse_capture(str(capture_path))

    assert len(result.packets) == 1
    packet = result.packets[0]
    assert packet.protocol == "SIP"
    assert packet.payload_protocol == "SIP"
    assert packet.source_ip == "192.0.2.10"
    assert packet.destination_ip == "198.51.100.20"


def test_ipv4_fragment_uses_first_fragment_protocol(tmp_path: Path) -> None:
    capture_path = tmp_path / "fragments.pcap"
    first = (
        Ether()
        / IP(src="192.0.2.10", dst="198.51.100.20", id=77, flags="MF")
        / ICMP(type=8)
        / Raw(load=b"a" * 32)
    )
    later = (
        Ether()
        / IP(
            src="192.0.2.10",
            dst="198.51.100.20",
            id=77,
            proto=1,
            frag=5,
        )
        / Raw(load=b"b" * 16)
    )
    wrpcap(str(capture_path), [first, later])

    result = parse_capture(str(capture_path))
    conversations = build_conversations(result.packets)

    assert [packet.protocol for packet in result.packets] == ["ICMP", "ICMP"]
    assert result.packets[1].fragment_offset == 40
    assert len(conversations) == 1
    assert conversations[0].packet_count == 2


def test_out_of_order_ipv4_fragment_is_associated_after_parsing(
    tmp_path: Path,
) -> None:
    capture_path = tmp_path / "out-of-order-fragments.pcap"
    later = (
        Ether()
        / IP(
            src="192.0.2.10",
            dst="198.51.100.20",
            id=88,
            proto=1,
            frag=5,
        )
        / Raw(load=b"b" * 16)
    )
    first = (
        Ether()
        / IP(src="192.0.2.10", dst="198.51.100.20", id=88, flags="MF")
        / ICMP(type=8)
        / Raw(load=b"a" * 32)
    )
    wrpcap(str(capture_path), [later, first])

    result = parse_capture(str(capture_path))

    assert [packet.protocol for packet in result.packets] == ["ICMP", "ICMP"]
    assert len(build_conversations(result.packets)) == 1


def test_transport_aware_port_labels(tmp_path: Path) -> None:
    capture_path = tmp_path / "transport-aware.pcap"
    wrpcap(
        str(capture_path),
        [
            Ether()
            / IP(src="192.0.2.1", dst="198.51.100.1")
            / TCP(sport=50000, dport=443),
            Ether()
            / IP(src="192.0.2.2", dst="198.51.100.2")
            / UDP(sport=50001, dport=443),
        ],
    )

    result = parse_capture(str(capture_path))

    assert [packet.protocol for packet in result.packets] == [
        "TLS/HTTPS-associated",
        "QUIC-associated",
    ]


def test_vlan_ipv4_packet_is_decoded(tmp_path: Path) -> None:
    capture_path = tmp_path / "vlan.pcap"
    wrpcap(
        str(capture_path),
        [
            Ether(type=0x8100)
            / Dot1Q(vlan=20, type=0x0800)
            / IP(src="192.0.2.10", dst="198.51.100.20")
            / UDP(sport=53000, dport=53)
        ],
    )

    result = parse_capture(str(capture_path))

    assert result.frame_breakdown == {"IPv4": 1}
    assert result.packets[0].protocol == "DNS-associated"


def test_ipv6_packet_is_visible(tmp_path: Path) -> None:
    capture_path = tmp_path / "ipv6.pcap"
    source = ipaddress.IPv6Address("2001:db8::10").packed
    destination = ipaddress.IPv6Address("2001:db8::20").packed
    udp_header = struct.pack("!HHHH", 53000, 53, 8, 0)
    ipv6_header = (
        struct.pack("!IHBB", 6 << 28, len(udp_header), 17, 64)
        + source
        + destination
    )
    wrpcap(
        str(capture_path),
        [
            Ether(type=0x86DD)
            / Raw(load=ipv6_header + udp_header)
        ],
    )

    result = parse_capture(str(capture_path))

    assert result.frame_breakdown == {"IPv6": 1}
    assert result.packets[0].network_layer == "IPv6"
    assert result.packets[0].protocol == "DNS-associated"


def test_payload_confirmed_cmp_label_is_applied_to_the_flow(
    tmp_path: Path,
) -> None:
    capture_path = tmp_path / "cmp.pcap"
    request = (
        Ether(
            src="02:00:00:00:00:01",
            dst="02:00:00:00:00:02",
        )
        / IP(src="127.0.0.1", dst="127.0.0.1")
        / TCP(sport=59935, dport=8080, flags="PA")
        / Raw(
            load=(
                b"POST /cmp HTTP/1.1\r\n"
                b"Content-Type: application/pkixcmp\r\n\r\n"
                b"payload"
            )
        )
    )
    response = (
        Ether(
            src="02:00:00:00:00:02",
            dst="02:00:00:00:00:01",
        )
        / IP(src="127.0.0.1", dst="127.0.0.1")
        / TCP(sport=8080, dport=59935, flags="A")
    )
    wrpcap(str(capture_path), [request, response])

    result = parse_capture(str(capture_path))

    assert [packet.protocol for packet in result.packets] == [
        "CMP over HTTP",
        "CMP over HTTP",
    ]
    assert [packet.payload_protocol for packet in result.packets] == [
        "CMP over HTTP",
        None,
    ]


def test_valid_unsupported_linktype_is_reported_not_rejected(
    tmp_path: Path,
) -> None:
    capture_path = tmp_path / "usb.pcap"
    payload = b"\x00" * 16
    capture_path.write_bytes(
        struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 220)
        + struct.pack("<IIII", 1, 0, len(payload), len(payload))
        + payload
    )

    result = parse_capture(str(capture_path))

    assert result.frames_processed == 1
    assert result.packets == []
    assert result.frame_breakdown == {"USB Linux": 1}
    assert result.unsupported_by_link_type == {"USB Linux": 1}


def test_loopback_self_traffic_is_not_double_counted(tmp_path: Path) -> None:
    capture_path = tmp_path / "loopback.pcap"
    wrpcap(
        str(capture_path),
        [
            Ether(
                src="02:00:00:00:00:01",
                dst="02:00:00:00:00:02",
            )
            / IP(src="127.0.0.1", dst="127.0.0.1")
            / TCP(sport=50000, dport=8080),
        ],
    )

    result = parse_capture(str(capture_path))
    profiles = build_device_profiles(result.packets)

    assert len(profiles) == 1
    assert profiles[0].packets_observed == 1
    assert profiles[0].bytes_observed == result.packets[0].length
    assert profiles[0].packets_sent == 1
    assert profiles[0].packets_received == 1
    assert profiles[0].endpoint_kind == "loopback"


def test_documentation_addresses_are_not_labeled_internal() -> None:
    assert classify_endpoint("192.0.2.10") == "documentation"
    assert classify_endpoint("198.51.100.20") == "documentation"
    assert classify_endpoint("203.0.113.30") == "documentation"
    assert classify_endpoint("2001:db8::10") == "documentation"


def test_dns_payload_confirmation_is_applied_to_the_flow(
    tmp_path: Path,
) -> None:
    capture_path = tmp_path / "dns-confirmed.pcap"
    question = (
        b"\x07example\x04test\x00"
        b"\x00\x01"
        b"\x00\x01"
    )
    query_payload = struct.pack(
        "!HHHHHH",
        0x1234,
        0x0100,
        1,
        0,
        0,
        0,
    ) + question
    response_payload = struct.pack(
        "!HHHHHH",
        0x1234,
        0x8180,
        1,
        0,
        0,
        0,
    ) + question
    query = (
        Ether(
            src="02:00:00:00:00:01",
            dst="02:00:00:00:00:02",
        )
        / IP(src="192.0.2.10", dst="192.0.2.53")
        / UDP(sport=53000, dport=53)
        / Raw(load=query_payload)
    )
    response = (
        Ether(
            src="02:00:00:00:00:02",
            dst="02:00:00:00:00:01",
        )
        / IP(src="192.0.2.53", dst="192.0.2.10")
        / UDP(sport=53, dport=53000)
        / Raw(load=response_payload)
    )
    wrpcap(str(capture_path), [query, response])

    result = parse_capture(str(capture_path))

    assert [packet.protocol for packet in result.packets] == ["DNS", "DNS"]
    assert [packet.payload_protocol for packet in result.packets] == [
        "DNS",
        "DNS",
    ]
    assert [packet.dns_transaction_id for packet in result.packets] == [
        0x1234,
        0x1234,
    ]
    assert [packet.dns_is_response for packet in result.packets] == [
        False,
        True,
    ]
    assert [packet.dns_question_name for packet in result.packets] == [
        "example.test",
        "example.test",
    ]
    assert [packet.dns_question_type for packet in result.packets] == [1, 1]
    assert result.packets[1].dns_response_code == 0



def test_icmp_echo_identifier_and_sequence_are_extracted(
    tmp_path: Path,
) -> None:
    capture_path = tmp_path / "icmp-identity.pcap"
    request = (
        Ether(
            src="02:00:00:00:00:01",
            dst="02:00:00:00:00:02",
        )
        / IP(src="192.0.2.10", dst="198.51.100.20")
        / ICMP(type=8, id=0x1234, seq=7)
        / Raw(load=b"echo")
    )
    reply = (
        Ether(
            src="02:00:00:00:00:02",
            dst="02:00:00:00:00:01",
        )
        / IP(src="198.51.100.20", dst="192.0.2.10")
        / ICMP(type=0, id=0x1234, seq=7)
        / Raw(load=b"echo")
    )
    wrpcap(str(capture_path), [request, reply])

    packets = parse_capture(str(capture_path)).packets

    assert [packet.icmp_type for packet in packets] == [8, 0]
    assert [packet.icmp_identifier for packet in packets] == [
        0x1234,
        0x1234,
    ]
    assert [packet.icmp_sequence for packet in packets] == [7, 7]

def test_capture_metrics_include_unsupported_frame_bytes_and_time(
    tmp_path: Path,
) -> None:
    capture_path = tmp_path / "timed.pcap"
    first = (
        Ether(
            src="02:00:00:00:00:01",
            dst="02:00:00:00:00:02",
        )
        / IP(src="192.0.2.1", dst="198.51.100.1")
        / UDP(sport=50000, dport=50001)
    )
    second = (
        Ether(
            src="02:00:00:00:00:02",
            dst="02:00:00:00:00:01",
        )
        / IP(src="198.51.100.1", dst="192.0.2.1")
        / UDP(sport=50001, dport=50000)
    )
    first.time = 100.0
    second.time = 102.5
    wrpcap(str(capture_path), [first, second])

    result = parse_capture(str(capture_path))

    assert result.total_wire_bytes == len(bytes(first)) + len(bytes(second))
    assert result.first_timestamp == 100.0
    assert result.last_timestamp == 102.5
    assert result.capture_duration == 2.5
