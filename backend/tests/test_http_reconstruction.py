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
SERVER_PORT = 8080


def _http_packet(
    number: int,
    *,
    source_ip: str = CLIENT,
    destination_ip: str = SERVER,
    source_port: int = CLIENT_PORT,
    destination_port: int = SERVER_PORT,
    sequence: int = 1000,
    payload_bytes: int = 100,
    method: str | None = None,
    target: str | None = None,
    status_code: int | None = None,
    reason: str | None = None,
    content_type: str | None = None,
    content_length: int | None = 0,
    body_bytes: int = 0,
    header_complete: bool = True,
    transfer_encoding: str | None = None,
    timestamp: float | None = None,
) -> PacketInfo:
    is_response = status_code is not None
    return PacketInfo(
        packet_number=number,
        timestamp=float(number) if timestamp is None else timestamp,
        source_ip=source_ip,
        destination_ip=destination_ip,
        protocol=(
            "CMP over HTTP"
            if content_type == "application/pkixcmp"
            else "HTTP"
        ),
        network_layer="IPv4",
        transport_protocol="TCP",
        payload_protocol=(
            "CMP over HTTP"
            if content_type == "application/pkixcmp"
            else "HTTP"
        ),
        source_port=source_port,
        destination_port=destination_port,
        length=payload_bytes + 54,
        tcp_flags=0x18,
        tcp_sequence=sequence,
        tcp_acknowledgement=0,
        tcp_window=65535,
        tcp_payload_bytes=payload_bytes,
        http_is_response=is_response,
        http_method=None if is_response else method,
        http_request_target=None if is_response else target,
        http_version="HTTP/1.1",
        http_status_code=status_code,
        http_reason_phrase=reason,
        http_host="example.invalid" if not is_response else None,
        http_content_type=content_type,
        http_content_length=content_length,
        http_transfer_encoding=transfer_encoding,
        http_header_bytes=payload_bytes - body_bytes,
        http_body_bytes_in_packet=body_bytes,
        http_header_complete=header_complete,
    )


def _continuation(
    number: int,
    *,
    sequence: int,
    payload_bytes: int,
    protocol: str = "CMP over HTTP",
    source_ip: str = CLIENT,
    destination_ip: str = SERVER,
    source_port: int = CLIENT_PORT,
    destination_port: int = SERVER_PORT,
) -> PacketInfo:
    return PacketInfo(
        packet_number=number,
        timestamp=float(number),
        source_ip=source_ip,
        destination_ip=destination_ip,
        protocol=protocol,
        network_layer="IPv4",
        transport_protocol="TCP",
        source_port=source_port,
        destination_port=destination_port,
        length=payload_bytes + 54,
        tcp_flags=0x18,
        tcp_sequence=sequence,
        tcp_acknowledgement=0,
        tcp_window=65535,
        tcp_payload_bytes=payload_bytes,
    )


def _events_by_type(packets: list[PacketInfo]) -> dict[str, list]:
    result = reconstruct_events(packets, build_conversations(packets))
    grouped: dict[str, list] = {}
    for event in result.events:
        grouped.setdefault(event.event_type, []).append(event)
    return grouped


def test_parser_extracts_http_request_and_response_metadata(
    tmp_path: Path,
) -> None:
    capture_path = tmp_path / "http.pcap"
    request = (
        b"POST /cmp HTTP/1.1\r\n"
        b"Host: example.invalid\r\n"
        b"Content-Type: application/pkixcmp\r\n"
        b"Content-Length: 3\r\n"
        b"Connection: keep-alive\r\n\r\nabc"
    )
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/pkixcmp\r\n"
        b"Content-Length: 2\r\n"
        b"Server: PacketLens Test\r\n\r\nok"
    )
    wrpcap(
        str(capture_path),
        [
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src=CLIENT, dst=SERVER)
            / TCP(sport=CLIENT_PORT, dport=SERVER_PORT, seq=100)
            / Raw(load=request),
            Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01")
            / IP(src=SERVER, dst=CLIENT)
            / TCP(sport=SERVER_PORT, dport=CLIENT_PORT, seq=500)
            / Raw(load=response),
        ],
    )

    parsed_request, parsed_response = parse_capture(str(capture_path)).packets

    assert parsed_request.http_is_response is False
    assert parsed_request.http_method == "POST"
    assert parsed_request.http_request_target == "/cmp"
    assert parsed_request.http_host == "example.invalid"
    assert parsed_request.http_content_type == "application/pkixcmp"
    assert parsed_request.http_content_length == 3
    assert parsed_request.http_body_bytes_in_packet == 3
    assert parsed_request.http_header_complete is True
    assert parsed_response.http_is_response is True
    assert parsed_response.http_status_code == 200
    assert parsed_response.http_reason_phrase == "OK"
    assert parsed_response.http_server == "PacketLens Test"
    assert parsed_response.http_body_bytes_in_packet == 2


def test_http_and_cmp_transactions_include_contiguous_body_evidence() -> None:
    request = _http_packet(
        1,
        method="POST",
        target="/cmp",
        sequence=1000,
        payload_bytes=120,
        content_type="application/pkixcmp",
        content_length=5,
        body_bytes=0,
        timestamp=10.0,
    )
    request_body = _continuation(2, sequence=1120, payload_bytes=5)
    response = _http_packet(
        3,
        source_ip=SERVER,
        destination_ip=CLIENT,
        source_port=SERVER_PORT,
        destination_port=CLIENT_PORT,
        sequence=5000,
        payload_bytes=103,
        status_code=200,
        reason="OK",
        content_type="application/pkixcmp",
        content_length=3,
        body_bytes=3,
        timestamp=10.05,
    )

    events = _events_by_type([request, request_body, response])
    http_event = events["http_transaction_matched"][0]
    cmp_event = events["cmp_http_transaction_matched"][0]

    assert http_event.evidence.packet_numbers == [1, 2, 3]
    assert http_event.attributes["request_message_complete"] is True
    assert http_event.attributes["response_message_complete"] is True
    assert http_event.attributes["response_time_ms"] == 50.0
    assert cmp_event.evidence.payload_packet_numbers == [2, 3]
    assert cmp_event.attributes["cmp_payload_decoded"] is False
    assert cmp_event.attributes["request_body_complete"] is True
    assert cmp_event.attributes["response_body_complete"] is True


def test_http_provisional_response_is_linked_to_final_response() -> None:
    request = _http_packet(1, method="GET", target="/", content_length=0)
    provisional = _http_packet(
        2,
        source_ip=SERVER,
        destination_ip=CLIENT,
        source_port=SERVER_PORT,
        destination_port=CLIENT_PORT,
        sequence=2000,
        status_code=100,
        reason="Continue",
        content_length=0,
    )
    final = _http_packet(
        3,
        source_ip=SERVER,
        destination_ip=CLIENT,
        source_port=SERVER_PORT,
        destination_port=CLIENT_PORT,
        sequence=2100,
        status_code=204,
        reason="No Content",
        content_length=None,
    )

    event = _events_by_type([request, provisional, final])[
        "http_transaction_matched"
    ][0]

    assert event.evidence.packet_numbers == [1, 2, 3]
    assert event.attributes["provisional_status_codes"] == [100]
    assert event.attributes["response_status_code"] == 204


def test_http_request_without_response_is_preserved() -> None:
    request = _http_packet(1, method="GET", target="/missing")

    event = _events_by_type([request])["http_request_unanswered"][0]

    assert event.status == "unmatched"
    assert event.attributes["method"] == "GET"
    assert event.evidence.packet_numbers == [1]


def test_http_response_without_request_is_preserved() -> None:
    response = _http_packet(
        1,
        source_ip=SERVER,
        destination_ip=CLIENT,
        source_port=SERVER_PORT,
        destination_port=CLIENT_PORT,
        status_code=404,
        reason="Not Found",
    )

    event = _events_by_type([response])[
        "http_response_without_request"
    ][0]

    assert event.status == "unmatched"
    assert event.attributes["response_status_code"] == 404
    assert event.evidence.packet_numbers == [1]


def test_http_body_gap_is_reported_as_incomplete() -> None:
    request = _http_packet(
        1,
        method="POST",
        target="/upload",
        sequence=1000,
        payload_bytes=100,
        content_length=10,
        body_bytes=0,
    )
    gapped_body = _continuation(
        2,
        sequence=1105,
        payload_bytes=10,
        protocol="HTTP",
    )

    event = _events_by_type([request, gapped_body])[
        "http_request_unanswered"
    ][0]

    assert event.attributes["request_message_complete"] is False
    assert "TCP payload gap" in event.attributes["request_incomplete_reason"]
    assert event.evidence.packet_numbers == [1]


def test_chunked_response_is_not_claimed_complete() -> None:
    request = _http_packet(1, method="GET", target="/stream")
    response = _http_packet(
        2,
        source_ip=SERVER,
        destination_ip=CLIENT,
        source_port=SERVER_PORT,
        destination_port=CLIENT_PORT,
        status_code=200,
        reason="OK",
        content_length=None,
        transfer_encoding="chunked",
        body_bytes=10,
    )

    event = _events_by_type([request, response])[
        "http_transaction_matched"
    ][0]

    assert event.attributes["response_message_complete"] is False
    assert "chunked" in event.attributes["response_incomplete_reason"]


def test_port_association_without_http_headers_creates_no_http_event() -> None:
    packet = PacketInfo(
        packet_number=1,
        timestamp=1.0,
        source_ip=CLIENT,
        destination_ip=SERVER,
        protocol="HTTP-associated",
        network_layer="IPv4",
        transport_protocol="TCP",
        source_port=CLIENT_PORT,
        destination_port=80,
        length=100,
        tcp_flags=0x18,
        tcp_sequence=100,
        tcp_payload_bytes=46,
    )

    events = _events_by_type([packet])

    assert "http_transaction_matched" not in events
    assert "http_request_unanswered" not in events
    assert "http_response_without_request" not in events
