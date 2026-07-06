from pathlib import Path

from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from backend.app.analysis.conversation_engine import build_conversations
from backend.app.analysis.reconstruction_engine import reconstruct_events
from backend.app.models.packet_info import PacketInfo
from backend.app.parser.pcap_parser import parse_capture


CLIENT = "192.0.2.10"
SERVER = "198.51.100.20"
CALL_ID = "call-123@example.invalid"


def _sip_packet(
    number: int,
    *,
    source_ip: str = CLIENT,
    destination_ip: str = SERVER,
    source_port: int = 5060,
    destination_port: int = 5060,
    method: str | None = None,
    status_code: int | None = None,
    reason: str | None = None,
    cseq_number: int = 1,
    cseq_method: str | None = None,
    timestamp: float | None = None,
    signal: str | None = None,
    duration_ms: int | None = None,
) -> PacketInfo:
    is_response = status_code is not None
    resolved_cseq_method = cseq_method or method
    return PacketInfo(
        packet_number=number,
        timestamp=float(number) if timestamp is None else timestamp,
        source_ip=source_ip,
        destination_ip=destination_ip,
        protocol="SIP",
        network_layer="IPv4",
        transport_protocol="UDP",
        payload_protocol="SIP",
        source_port=source_port,
        destination_port=destination_port,
        length=500,
        sip_is_response=is_response,
        sip_method=None if is_response else method,
        sip_status_code=status_code,
        sip_reason_phrase=reason,
        sip_request_uri=(
            None if is_response else "sip:echo@example.invalid"
        ),
        sip_call_id=CALL_ID,
        sip_cseq_number=cseq_number,
        sip_cseq_method=resolved_cseq_method,
        sip_from="<sip:caller@example.invalid>",
        sip_to="<sip:echo@example.invalid>",
        sip_content_type=(
            "application/dtmf-relay" if signal is not None else None
        ),
        sip_content_length=26 if signal is not None else 0,
        sip_via_branch=f"z9hG4bK-{cseq_number}-{method or status_code}",
        sip_dtmf_signal=signal,
        sip_dtmf_duration_ms=duration_ms,
    )


def _events_by_type(packets: list[PacketInfo]) -> dict[str, list]:
    result = reconstruct_events(packets, build_conversations(packets))
    grouped: dict[str, list] = {}
    for event in result.events:
        grouped.setdefault(event.event_type, []).append(event)
    return grouped


def test_parser_extracts_sip_and_dtmf_metadata(tmp_path: Path) -> None:
    capture_path = tmp_path / "sip-dtmf.pcap"
    body = b"Signal= 4\r\nDuration= 180\r\n"
    request_payload = (
        b"INFO sip:echo@example.invalid SIP/2.0\r\n"
        b"Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-info\r\n"
        b"From: <sip:caller@example.invalid>\r\n"
        b"To: <sip:echo@example.invalid>\r\n"
        b"Call-ID: call-123@example.invalid\r\n"
        b"CSeq: 9 INFO\r\n"
        b"User-Agent: PacketLens Test\r\n"
        b"Content-Type: application/dtmf-relay\r\n"
        + f"Content-Length: {len(body)}\r\n\r\n".encode()
        + body
    )
    response_payload = (
        b"SIP/2.0 200 OK\r\n"
        b"Call-ID: call-123@example.invalid\r\n"
        b"CSeq: 9 INFO\r\n"
        b"Server: PacketLens Test Server\r\n"
        b"Content-Length: 0\r\n\r\n"
    )
    wrpcap(
        str(capture_path),
        [
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src=CLIENT, dst=SERVER)
            / UDP(sport=5060, dport=5060)
            / Raw(load=request_payload),
            Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01")
            / IP(src=SERVER, dst=CLIENT)
            / UDP(sport=5060, dport=5060)
            / Raw(load=response_payload),
        ],
    )

    packets = parse_capture(str(capture_path)).packets
    request, response = packets

    assert request.sip_is_response is False
    assert request.sip_method == "INFO"
    assert request.sip_request_uri == "sip:echo@example.invalid"
    assert request.sip_call_id == CALL_ID
    assert request.sip_cseq_number == 9
    assert request.sip_cseq_method == "INFO"
    assert request.sip_via_branch == "z9hG4bK-info"
    assert request.sip_dtmf_signal == "4"
    assert request.sip_dtmf_duration_ms == 180
    assert response.sip_is_response is True
    assert response.sip_status_code == 200
    assert response.sip_reason_phrase == "OK"
    assert response.sip_server == "PacketLens Test Server"


def test_sip_transaction_matches_provisional_and_final_responses() -> None:
    packets = [
        _sip_packet(1, method="INVITE", timestamp=10.0),
        _sip_packet(
            2,
            source_ip=SERVER,
            destination_ip=CLIENT,
            status_code=100,
            reason="Trying",
            cseq_method="INVITE",
            timestamp=10.01,
        ),
        _sip_packet(
            3,
            source_ip=SERVER,
            destination_ip=CLIENT,
            status_code=200,
            reason="OK",
            cseq_method="INVITE",
            timestamp=10.04,
        ),
    ]

    event = _events_by_type(packets)["sip_transaction_matched"][0]

    assert event.status == "matched"
    assert event.directionality == "bidirectional"
    assert event.evidence.packet_numbers == [1, 2, 3]
    assert event.attributes["response_codes"] == [100, 200]
    assert event.attributes["final_status_code"] == 200
    assert event.attributes["response_time_ms"] == 40.0


def test_sip_ack_is_observed_without_being_marked_unanswered() -> None:
    packets = [_sip_packet(5, method="ACK", cseq_method="ACK")]

    events = _events_by_type(packets)

    assert "sip_request_unanswered" not in events
    ack = events["sip_ack_observed"][0]
    assert ack.status == "observed"
    assert ack.evidence.packet_numbers == [5]


def test_sip_info_dtmf_is_linked_to_success_response() -> None:
    packets = [
        _sip_packet(
            10,
            method="INFO",
            cseq_number=9,
            signal="4",
            duration_ms=180,
            timestamp=20.0,
        ),
        _sip_packet(
            11,
            source_ip=SERVER,
            destination_ip=CLIENT,
            status_code=200,
            reason="OK",
            cseq_number=9,
            cseq_method="INFO",
            timestamp=20.09,
        ),
    ]

    event = _events_by_type(packets)["sip_dtmf_relay"][0]

    assert event.status == "matched"
    assert event.evidence.packet_numbers == [10, 11]
    assert event.evidence.payload_packet_numbers == [10]
    assert event.attributes["signal"] == "4"
    assert event.attributes["duration_ms"] == 180
    assert event.attributes["acknowledged"] is True


def test_sip_request_without_response_is_preserved() -> None:
    packets = [_sip_packet(20, method="BYE", cseq_number=2)]

    event = _events_by_type(packets)["sip_request_unanswered"][0]

    assert event.status == "unmatched"
    assert event.attributes["method"] == "BYE"
    assert event.evidence.packet_numbers == [20]


def test_sip_response_without_request_is_preserved() -> None:
    packets = [
        _sip_packet(
            30,
            source_ip=SERVER,
            destination_ip=CLIENT,
            status_code=486,
            reason="Busy Here",
            cseq_method="INVITE",
        )
    ]

    event = _events_by_type(packets)["sip_response_without_request"][0]

    assert event.status == "unmatched"
    assert event.attributes["response_codes"] == [486]
    assert event.evidence.packet_numbers == [30]


def test_sip_call_event_is_incomplete_when_bye_is_not_captured() -> None:
    packets = [
        _sip_packet(1, method="INVITE", cseq_number=1),
        _sip_packet(
            2,
            source_ip=SERVER,
            destination_ip=CLIENT,
            status_code=200,
            reason="OK",
            cseq_number=1,
            cseq_method="INVITE",
        ),
        _sip_packet(3, method="ACK", cseq_number=1, cseq_method="ACK"),
    ]

    call = _events_by_type(packets)["sip_call_observed"][0]

    assert call.status == "incomplete"
    assert call.attributes["setup_status"] == "established"
    assert call.attributes["termination_status"] == "not_observed"
    assert call.attributes["established_invite_cseqs"] == [1]
    assert "complete call lifetime cannot be established" in call.summary


def test_sip_call_event_marks_successful_bye_termination() -> None:
    packets = [
        _sip_packet(1, method="INVITE", cseq_number=1),
        _sip_packet(
            2,
            source_ip=SERVER,
            destination_ip=CLIENT,
            status_code=200,
            reason="OK",
            cseq_number=1,
            cseq_method="INVITE",
        ),
        _sip_packet(3, method="ACK", cseq_number=1, cseq_method="ACK"),
        _sip_packet(4, method="BYE", cseq_number=2),
        _sip_packet(
            5,
            source_ip=SERVER,
            destination_ip=CLIENT,
            status_code=200,
            reason="OK",
            cseq_number=2,
            cseq_method="BYE",
        ),
    ]

    call = _events_by_type(packets)["sip_call_observed"][0]

    assert call.status == "matched"
    assert call.attributes["setup_status"] == "established"
    assert call.attributes["termination_status"] == "completed"
    assert call.attributes["completed_bye_cseqs"] == [2]
