from backend.app.analysis.conversation_engine import build_conversations
from backend.app.models.packet_info import PacketInfo
from backend.app.utils.protocol_identifier import identify_protocol


def _packet(
    number: int,
    source_ip: str,
    destination_ip: str,
    source_port: int | None,
    destination_port: int | None,
    protocol: str = "TCP",
) -> PacketInfo:
    return PacketInfo(
        packet_number=number,
        timestamp=float(number),
        source_ip=source_ip,
        destination_ip=destination_ip,
        protocol=protocol,
        network_layer="IPv4",
        transport_protocol=protocol,
        source_port=source_port,
        destination_port=destination_port,
        length=60,
    )


def test_bidirectional_flow_tracks_both_observed_directions() -> None:
    conversations = build_conversations(
        [
            _packet(1, "192.0.2.10", "198.51.100.20", 50000, 443),
            _packet(2, "198.51.100.20", "192.0.2.10", 443, 50000),
            _packet(3, "192.0.2.10", "198.51.100.20", 50000, 443),
        ]
    )

    assert len(conversations) == 1
    flow = conversations[0]
    assert flow.directionality == "bidirectional"
    assert flow.forward_packet_count == 2
    assert flow.reverse_packet_count == 1


def test_multicast_flow_is_not_called_bidirectional() -> None:
    conversations = build_conversations(
        [
            _packet(
                1,
                "192.0.2.10",
                "239.255.255.250",
                50000,
                1900,
                "UDP",
            )
        ]
    )

    assert conversations[0].directionality == "multicast"
    assert conversations[0].reverse_packet_count == 0


def test_ssdp_classification_is_transport_and_payload_aware() -> None:
    confirmed, payload_label = identify_protocol(
        50000,
        1900,
        "UDP",
        b'M-SEARCH * HTTP/1.1\r\nST: ssdp:all\r\n\r\n',
    )
    associated, associated_payload = identify_protocol(
        50000,
        1900,
        "UDP",
        b"",
    )

    assert (confirmed, payload_label) == ("SSDP", "SSDP")
    assert (associated, associated_payload) == ("SSDP-associated", None)
