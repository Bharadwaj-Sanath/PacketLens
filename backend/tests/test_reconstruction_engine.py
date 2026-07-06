import pytest
from pydantic import ValidationError

from backend.app.analysis.conversation_engine import build_conversations
from backend.app.analysis.reconstruction_engine import reconstruct_events
from backend.app.models.packet_info import PacketInfo
from backend.app.models.reconstructed_event import PacketEvidence


def _packet(
    number: int,
    source_ip: str,
    destination_ip: str,
    source_port: int | None,
    destination_port: int | None,
    *,
    protocol: str = "TCP",
    payload_protocol: str | None = None,
    transport_protocol: str | None = None,
    timestamp: float | None = None,
    tcp_flags: int | None = None,
    tcp_sequence: int | None = None,
    tcp_acknowledgement: int | None = None,
    tcp_payload_bytes: int = 0,
) -> PacketInfo:
    return PacketInfo(
        packet_number=number,
        timestamp=float(number) if timestamp is None else timestamp,
        source_ip=source_ip,
        destination_ip=destination_ip,
        protocol=protocol,
        network_layer="IPv4",
        transport_protocol=(
            transport_protocol
            if transport_protocol is not None
            else "TCP" if source_port is not None else protocol
        ),
        payload_protocol=payload_protocol,
        source_port=source_port,
        destination_port=destination_port,
        length=60,
        tcp_flags=tcp_flags,
        tcp_sequence=tcp_sequence,
        tcp_acknowledgement=tcp_acknowledgement,
        tcp_payload_bytes=tcp_payload_bytes,
    )


def test_foundation_events_link_every_packet_to_a_flow() -> None:
    packets = [
        _packet(1, "192.0.2.10", "198.51.100.20", 50000, 443),
        _packet(2, "198.51.100.20", "192.0.2.10", 443, 50000),
        _packet(
            3,
            "192.0.2.10",
            "198.51.100.20",
            53000,
            53,
            protocol="DNS",
            payload_protocol="DNS",
            transport_protocol="UDP",
        ),
    ]

    result = reconstruct_events(packets, build_conversations(packets))

    assert result.summary.event_count == 3
    assert result.summary.flow_event_count == 2
    assert result.summary.higher_level_event_count == 1
    assert result.summary.analyzed_packets == 3
    assert result.summary.linked_packets == 3
    assert result.summary.evidence_coverage_percent == 100.0
    assert result.summary.higher_level_linked_packets == 2
    assert result.summary.higher_level_evidence_coverage_percent == 66.67
    assert result.summary.event_type_counts == {
        "flow_observed": 2,
        "tcp_session_observed": 1,
    }
    assert result.summary.unlinked_packet_numbers == []

    linked_numbers = {
        packet_number
        for event in result.events
        for packet_number in event.evidence.packet_numbers
    }
    assert linked_numbers == {1, 2, 3}
    assert all(event.classification_scope == "flow" for event in result.events)


def test_payload_evidence_is_separate_from_flow_classification() -> None:
    packets = [
        _packet(
            1,
            "127.0.0.1",
            "127.0.0.1",
            59935,
            8080,
            protocol="CMP over HTTP",
        ),
        _packet(
            2,
            "127.0.0.1",
            "127.0.0.1",
            8080,
            59935,
            protocol="CMP over HTTP",
            payload_protocol="CMP over HTTP",
        ),
        _packet(
            3,
            "127.0.0.1",
            "127.0.0.1",
            59935,
            8080,
            protocol="CMP over HTTP",
        ),
    ]

    result = reconstruct_events(packets, build_conversations(packets))
    event = result.events[0]

    assert event.protocol == "CMP over HTTP"
    assert event.evidence.packet_numbers == [1, 2, 3]
    assert event.evidence.payload_packet_numbers == [2]
    assert event.attributes["payload_evidence_packet_count"] == 1
    assert "classified as CMP over HTTP" in event.summary


def test_event_ids_are_deterministic_for_the_same_capture() -> None:
    packets = [
        _packet(7, "192.0.2.1", "192.0.2.2", 40000, 80),
        _packet(8, "192.0.2.2", "192.0.2.1", 80, 40000),
    ]
    conversations = build_conversations(packets)

    first = reconstruct_events(packets, conversations)
    second = reconstruct_events(packets, conversations)

    assert [event.event_id for event in first.events] == [
        event.event_id for event in second.events
    ]
    assert first.events[0].event_id.startswith("flow-")


def test_multicast_foundation_event_remains_directional() -> None:
    packets = [
        _packet(
            1,
            "192.0.2.10",
            "239.255.255.250",
            50000,
            1900,
            protocol="SSDP",
            payload_protocol="SSDP",
            transport_protocol="UDP",
        )
    ]

    result = reconstruct_events(packets, build_conversations(packets))
    event = result.events[0]

    assert event.directionality == "multicast"
    assert "→" in event.summary
    assert "↔" not in event.summary
    assert result.summary.flow_event_count == 1
    assert result.summary.higher_level_event_count == 0
    assert result.summary.higher_level_linked_packets == 0
    assert result.summary.higher_level_evidence_coverage_percent == 0.0


def test_packet_evidence_rejects_invalid_references() -> None:
    with pytest.raises(ValidationError):
        PacketEvidence(
            packet_numbers=[2, 1, 2],
            payload_packet_numbers=[3],
            packet_count=3,
            first_packet_number=2,
            last_packet_number=2,
        )


def test_empty_reconstruction_result_is_explicit() -> None:
    result = reconstruct_events([], [])

    assert result.events == []
    assert result.summary.event_count == 0
    assert result.summary.flow_event_count == 0
    assert result.summary.higher_level_event_count == 0
    assert result.summary.analyzed_packets == 0
    assert result.summary.linked_packets == 0
    assert result.summary.evidence_coverage_percent == 0.0
    assert result.summary.higher_level_linked_packets == 0
    assert result.summary.higher_level_evidence_coverage_percent == 0.0
    assert result.summary.event_type_counts == {}
    assert result.summary.unlinked_packet_numbers == []
