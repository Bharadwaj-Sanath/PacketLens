from backend.app.analysis.conversation_engine import build_conversations
from backend.app.analysis.reconstruction_engine import reconstruct_events
from backend.app.models.packet_info import PacketInfo


def _packet(
    number: int,
    source_ip: str,
    destination_ip: str,
    source_port: int,
    destination_port: int,
    *,
    protocol: str,
    transport_protocol: str,
    tcp_flags: int | None = None,
    tcp_sequence: int | None = None,
    tcp_acknowledgement: int | None = None,
) -> PacketInfo:
    return PacketInfo(
        packet_number=number,
        timestamp=float(number),
        source_ip=source_ip,
        destination_ip=destination_ip,
        protocol=protocol,
        network_layer="IPv4",
        transport_protocol=transport_protocol,
        source_port=source_port,
        destination_port=destination_port,
        length=60,
        tcp_flags=tcp_flags,
        tcp_sequence=tcp_sequence,
        tcp_acknowledgement=tcp_acknowledgement,
    )


def test_flow_only_capture_reports_zero_higher_level_coverage() -> None:
    packets = [
        _packet(
            1,
            "192.0.2.10",
            "239.255.255.250",
            50000,
            1900,
            protocol="SSDP",
            transport_protocol="UDP",
        )
    ]

    result = reconstruct_events(packets, build_conversations(packets))
    summary = result.summary

    assert summary.event_count == 1
    assert summary.flow_event_count == 1
    assert summary.higher_level_event_count == 0
    assert summary.linked_packets == 1
    assert summary.evidence_coverage_percent == 100.0
    assert summary.higher_level_linked_packets == 0
    assert summary.higher_level_evidence_coverage_percent == 0.0


def test_overlapping_higher_level_events_count_unique_packet_evidence() -> None:
    packets = [
        _packet(
            1,
            "192.0.2.10",
            "198.51.100.20",
            50000,
            443,
            protocol="TLS/HTTPS-associated",
            transport_protocol="TCP",
            tcp_flags=0x02,
            tcp_sequence=100,
            tcp_acknowledgement=0,
        ),
        _packet(
            2,
            "198.51.100.20",
            "192.0.2.10",
            443,
            50000,
            protocol="TLS/HTTPS-associated",
            transport_protocol="TCP",
            tcp_flags=0x12,
            tcp_sequence=200,
            tcp_acknowledgement=101,
        ),
        _packet(
            3,
            "192.0.2.10",
            "198.51.100.20",
            50000,
            443,
            protocol="TLS/HTTPS-associated",
            transport_protocol="TCP",
            tcp_flags=0x10,
            tcp_sequence=101,
            tcp_acknowledgement=201,
        ),
    ]

    result = reconstruct_events(packets, build_conversations(packets))
    summary = result.summary

    assert summary.flow_event_count == 1
    assert summary.higher_level_event_count == 2
    assert summary.higher_level_linked_packets == 3
    assert summary.higher_level_evidence_coverage_percent == 100.0
