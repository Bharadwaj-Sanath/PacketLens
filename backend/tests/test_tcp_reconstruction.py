from pathlib import Path

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from backend.app.analysis.conversation_engine import build_conversations
from backend.app.analysis.reconstruction_engine import reconstruct_events
from backend.app.models.packet_info import PacketInfo
from backend.app.parser.pcap_parser import parse_capture

CLIENT = "192.0.2.10"
SERVER = "198.51.100.20"
CLIENT_PORT = 50000
SERVER_PORT = 443


def _tcp_packet(
    number: int,
    source_ip: str,
    destination_ip: str,
    source_port: int,
    destination_port: int,
    *,
    flags: int,
    sequence: int,
    acknowledgement: int,
    payload_bytes: int = 0,
) -> PacketInfo:
    return PacketInfo(
        packet_number=number,
        timestamp=float(number),
        source_ip=source_ip,
        destination_ip=destination_ip,
        protocol="TLS/HTTPS-associated",
        network_layer="IPv4",
        transport_protocol="TCP",
        source_port=source_port,
        destination_port=destination_port,
        length=60 + payload_bytes,
        tcp_flags=flags,
        tcp_sequence=sequence,
        tcp_acknowledgement=acknowledgement,
        tcp_window=65535,
        tcp_payload_bytes=payload_bytes,
    )


def _handshake_packets() -> list[PacketInfo]:
    return [
        _tcp_packet(
            1,
            CLIENT,
            SERVER,
            CLIENT_PORT,
            SERVER_PORT,
            flags=0x02,
            sequence=100,
            acknowledgement=0,
        ),
        _tcp_packet(
            2,
            SERVER,
            CLIENT,
            SERVER_PORT,
            CLIENT_PORT,
            flags=0x12,
            sequence=200,
            acknowledgement=101,
        ),
        _tcp_packet(
            3,
            CLIENT,
            SERVER,
            CLIENT_PORT,
            SERVER_PORT,
            flags=0x10,
            sequence=101,
            acknowledgement=201,
        ),
    ]


def _events_by_type(packets: list[PacketInfo]) -> dict[str, list]:
    result = reconstruct_events(packets, build_conversations(packets))
    grouped: dict[str, list] = {}
    for event in result.events:
        grouped.setdefault(event.event_type, []).append(event)
    return grouped


def test_parser_extracts_tcp_sequence_ack_window_and_payload_size(
    tmp_path: Path,
) -> None:
    capture_path = tmp_path / "tcp-fields.pcap"
    packet = (
        Ether(
            src="02:00:00:00:00:10",
            dst="02:00:00:00:00:20",
        )
        / IP(src=CLIENT, dst=SERVER)
        / TCP(
            sport=CLIENT_PORT,
            dport=SERVER_PORT,
            flags="PA",
            seq=12345,
            ack=67890,
            window=4096,
        )
        / Raw(load=b"packetlens")
    )
    packet.time = 1.0
    wrpcap(str(capture_path), [packet])

    parsed = parse_capture(str(capture_path)).packets[0]

    assert parsed.tcp_flags == 0x18
    assert parsed.tcp_sequence == 12345
    assert parsed.tcp_acknowledgement == 67890
    assert parsed.tcp_window == 4096
    assert parsed.tcp_payload_bytes == len(b"packetlens")


def test_complete_handshake_emits_connection_established_event() -> None:
    packets = _handshake_packets()
    events = _events_by_type(packets)

    assert len(events["tcp_session_observed"]) == 1
    assert len(events["tcp_connection_established"]) == 1

    session = events["tcp_session_observed"][0]
    established = events["tcp_connection_established"][0]

    assert session.status == "matched"
    assert session.attributes["handshake_status"] == "complete"
    assert session.attributes["session_state"] == (
        "established_no_termination_observed"
    )
    assert session.attributes["handshake_packet_numbers"] == [1, 2, 3]
    assert established.evidence.packet_numbers == [1, 2, 3]
    assert established.attributes["initiator"] == f"{CLIENT}:{CLIENT_PORT}"
    assert established.attributes["responder"] == f"{SERVER}:{SERVER_PORT}"


def test_midstream_tcp_session_is_explicitly_incomplete() -> None:
    packets = [
        _tcp_packet(
            10,
            CLIENT,
            SERVER,
            CLIENT_PORT,
            SERVER_PORT,
            flags=0x18,
            sequence=500,
            acknowledgement=700,
            payload_bytes=25,
        ),
        _tcp_packet(
            11,
            SERVER,
            CLIENT,
            SERVER_PORT,
            CLIENT_PORT,
            flags=0x10,
            sequence=700,
            acknowledgement=525,
        ),
    ]

    events = _events_by_type(packets)
    session = events["tcp_session_observed"][0]

    assert "tcp_connection_established" not in events
    assert session.status == "incomplete"
    assert session.attributes["handshake_status"] == "not_observed"
    assert session.attributes["session_state"] == "midstream_payload_observed"
    assert "without its complete opening handshake" in session.summary
    assert session.evidence.payload_packet_numbers == [10]


def test_complete_fin_close_emits_closed_event() -> None:
    packets = _handshake_packets() + [
        _tcp_packet(
            4,
            CLIENT,
            SERVER,
            CLIENT_PORT,
            SERVER_PORT,
            flags=0x18,
            sequence=101,
            acknowledgement=201,
            payload_bytes=5,
        ),
        _tcp_packet(
            5,
            SERVER,
            CLIENT,
            SERVER_PORT,
            CLIENT_PORT,
            flags=0x10,
            sequence=201,
            acknowledgement=106,
        ),
        _tcp_packet(
            6,
            CLIENT,
            SERVER,
            CLIENT_PORT,
            SERVER_PORT,
            flags=0x11,
            sequence=106,
            acknowledgement=201,
        ),
        _tcp_packet(
            7,
            SERVER,
            CLIENT,
            SERVER_PORT,
            CLIENT_PORT,
            flags=0x10,
            sequence=201,
            acknowledgement=107,
        ),
        _tcp_packet(
            8,
            SERVER,
            CLIENT,
            SERVER_PORT,
            CLIENT_PORT,
            flags=0x11,
            sequence=201,
            acknowledgement=107,
        ),
        _tcp_packet(
            9,
            CLIENT,
            SERVER,
            CLIENT_PORT,
            SERVER_PORT,
            flags=0x10,
            sequence=107,
            acknowledgement=202,
        ),
    ]

    events = _events_by_type(packets)
    session = events["tcp_session_observed"][0]
    closed = events["tcp_connection_closed"][0]

    assert session.attributes["termination_status"] == "fin_complete"
    assert session.attributes["session_state"] == "established_closed"
    assert closed.status == "matched"
    assert closed.attributes["fin_packet_numbers"] == [6, 8]
    assert closed.attributes["ack_packet_numbers"] == [7, 9]
    assert closed.evidence.packet_numbers == [6, 7, 8, 9]


def test_reset_event_does_not_claim_a_cause() -> None:
    packets = _handshake_packets() + [
        _tcp_packet(
            4,
            SERVER,
            CLIENT,
            SERVER_PORT,
            CLIENT_PORT,
            flags=0x14,
            sequence=201,
            acknowledgement=101,
        )
    ]

    events = _events_by_type(packets)
    session = events["tcp_session_observed"][0]
    reset = events["tcp_connection_reset"][0]

    assert session.attributes["termination_status"] == "reset"
    assert session.attributes["session_state"] == "established_reset"
    assert reset.evidence.packet_numbers == [4]
    assert reset.attributes["reset_packet_numbers"] == [4]
    assert "does not determine the cause" in reset.summary


def test_reused_tcp_tuple_is_split_into_capture_visible_sessions() -> None:
    packets = [
        _tcp_packet(
            1,
            CLIENT,
            SERVER,
            CLIENT_PORT,
            SERVER_PORT,
            flags=0x02,
            sequence=100,
            acknowledgement=0,
        ),
        _tcp_packet(
            2,
            CLIENT,
            SERVER,
            CLIENT_PORT,
            SERVER_PORT,
            flags=0x02,
            sequence=500,
            acknowledgement=0,
        ),
        _tcp_packet(
            3,
            SERVER,
            CLIENT,
            SERVER_PORT,
            CLIENT_PORT,
            flags=0x12,
            sequence=900,
            acknowledgement=501,
        ),
        _tcp_packet(
            4,
            CLIENT,
            SERVER,
            CLIENT_PORT,
            SERVER_PORT,
            flags=0x10,
            sequence=501,
            acknowledgement=901,
        ),
    ]

    events = _events_by_type(packets)
    sessions = events["tcp_session_observed"]

    assert len(sessions) == 2
    assert sessions[0].attributes["session_index"] == 1
    assert sessions[0].attributes["session_count_for_flow"] == 2
    assert sessions[0].attributes["handshake_status"] == "partial"
    assert sessions[0].evidence.packet_numbers == [1]
    assert sessions[1].attributes["session_index"] == 2
    assert sessions[1].attributes["handshake_status"] == "complete"
    assert sessions[1].evidence.packet_numbers == [2, 3, 4]
    assert len(events["tcp_connection_established"]) == 1


def test_syn_retransmission_remains_in_one_session_segment() -> None:
    packets = [
        _tcp_packet(
            1,
            CLIENT,
            SERVER,
            CLIENT_PORT,
            SERVER_PORT,
            flags=0x02,
            sequence=100,
            acknowledgement=0,
        ),
        _tcp_packet(
            2,
            CLIENT,
            SERVER,
            CLIENT_PORT,
            SERVER_PORT,
            flags=0x02,
            sequence=100,
            acknowledgement=0,
        ),
        _tcp_packet(
            3,
            SERVER,
            CLIENT,
            SERVER_PORT,
            CLIENT_PORT,
            flags=0x12,
            sequence=200,
            acknowledgement=101,
        ),
        _tcp_packet(
            4,
            CLIENT,
            SERVER,
            CLIENT_PORT,
            SERVER_PORT,
            flags=0x10,
            sequence=101,
            acknowledgement=201,
        ),
    ]

    events = _events_by_type(packets)
    sessions = events["tcp_session_observed"]

    assert len(sessions) == 1
    assert sessions[0].evidence.packet_numbers == [1, 2, 3, 4]
    assert sessions[0].attributes["handshake_status"] == "complete"
    assert len(events["tcp_connection_established"]) == 1
