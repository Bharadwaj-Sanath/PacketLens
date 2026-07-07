from pathlib import Path

import pytest

from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.utils import PcapNgWriter, rdpcap, wrpcap

from backend.app.analysis.conversation_engine import build_conversations
from backend.app.analysis.device_profiler import build_device_profiles
from backend.app.parser.pcap_parser import parse_pcap

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SAMPLE_PCAP = PROJECT_ROOT / "sample_pcaps" / "packetlens-demo.pcap"


def test_parse_valid_pcap() -> None:
    packets = parse_pcap(str(SAMPLE_PCAP))

    assert packets
    assert all(packet.source_ip for packet in packets)
    assert all(packet.destination_ip for packet in packets)


def test_parse_pcapng(tmp_path: Path) -> None:
    source_packets = rdpcap(str(SAMPLE_PCAP))
    pcapng_path = tmp_path / "sample.pcapng"

    writer = PcapNgWriter(str(pcapng_path))
    try:
        for packet in source_packets:
            writer.write(packet)
    finally:
        writer.close()

    parsed_packets = parse_pcap(str(pcapng_path))

    assert parsed_packets
    assert len(parsed_packets) == len(source_packets)


def test_non_ip_frames_do_not_create_blank_endpoints(
    tmp_path: Path,
) -> None:
    capture_path = tmp_path / "mixed.pcap"
    packets = [
        Ether()
        / ARP(
            psrc="192.0.2.1",
            pdst="192.0.2.2",
        ),
        Ether()
        / IP(
            src="192.0.2.10",
            dst="198.51.100.20",
        )
        / UDP(
            sport=53000,
            dport=53,
        ),
    ]
    wrpcap(str(capture_path), packets)

    parsed_packets = parse_pcap(str(capture_path))
    devices = build_device_profiles(parsed_packets)
    conversations = build_conversations(parsed_packets)

    assert len(parsed_packets) == 2
    assert [packet.protocol for packet in parsed_packets] == ["ARP", "DNS-associated"]
    assert [packet.packet_number for packet in parsed_packets] == [1, 2]
    assert all(device.ip_address for device in devices)
    assert all(conversation.source_ip for conversation in conversations)
    assert all(
        conversation.destination_ip
        for conversation in conversations
    )


def test_unexpected_parser_error_is_not_misclassified(
    monkeypatch,
    tmp_path: Path,
) -> None:
    capture_path = tmp_path / "unexpected.pcap"
    capture_path.write_bytes(b"non-empty")

    def raise_unexpected_error(_capture_file):
        raise RuntimeError("unexpected parser defect")

    monkeypatch.setattr(
        "backend.app.parser.pcap_parser.RawPcapReader",
        raise_unexpected_error,
    )

    with pytest.raises(
        RuntimeError,
        match="unexpected parser defect",
    ):
        parse_pcap(str(capture_path))


def test_incremental_parser_stops_at_frame_limit(tmp_path: Path) -> None:
    capture_path = tmp_path / "limited.pcap"
    packets = [
        Ether()
        / IP(
            src=f"192.0.2.{index + 1}",
            dst="198.51.100.10",
        )
        / UDP(sport=40000 + index, dport=53)
        for index in range(3)
    ]
    wrpcap(str(capture_path), packets)

    from backend.app.parser.pcap_parser import parse_capture

    result = parse_capture(
        str(capture_path),
        max_frames=2,
        max_seconds=60,
    )

    assert result.is_partial is True
    assert result.limit_reason == "frame_limit"
    assert result.frames_processed == 2
    assert len(result.packets) == 2
    assert [packet.packet_number for packet in result.packets] == [1, 2]


def test_incremental_parser_stops_at_time_limit(
    monkeypatch,
) -> None:
    from backend.app.parser import pcap_parser

    times = iter([0.0, 2.0])
    monkeypatch.setattr(
        pcap_parser.time,
        "monotonic",
        lambda: next(times),
    )

    result = pcap_parser.parse_capture(
        str(SAMPLE_PCAP),
        max_frames=100,
        max_seconds=1,
    )

    assert result.is_partial is True
    assert result.limit_reason == "time_limit"
    assert result.frames_processed == 0
    assert result.packets == []
