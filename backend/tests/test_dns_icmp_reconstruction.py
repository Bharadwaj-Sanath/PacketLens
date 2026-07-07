from backend.app.analysis.conversation_engine import build_conversations
from backend.app.analysis.reconstruction_engine import reconstruct_events
from backend.app.models.packet_info import PacketInfo


def _dns_packet(
    number: int,
    source_ip: str,
    destination_ip: str,
    source_port: int,
    destination_port: int,
    *,
    transaction_id: int,
    is_response: bool,
    name: str = "example.test",
    question_type: int = 1,
    response_code: int = 0,
    answer_count: int = 0,
    timestamp: float | None = None,
) -> PacketInfo:
    return PacketInfo(
        packet_number=number,
        timestamp=float(number) if timestamp is None else timestamp,
        source_ip=source_ip,
        destination_ip=destination_ip,
        protocol="DNS",
        network_layer="IPv4",
        transport_protocol="UDP",
        payload_protocol="DNS",
        source_port=source_port,
        destination_port=destination_port,
        length=90,
        dns_transaction_id=transaction_id,
        dns_is_response=is_response,
        dns_opcode=0,
        dns_response_code=response_code,
        dns_question_name=name,
        dns_question_type=question_type,
        dns_question_class=1,
        dns_answer_count=answer_count,
        dns_authority_count=0,
        dns_additional_count=0,
    )


def _icmp_packet(
    number: int,
    source_ip: str,
    destination_ip: str,
    *,
    icmp_type: int,
    identifier: int,
    sequence: int,
    transport_protocol: str = "ICMP",
    network_layer: str = "IPv4",
    timestamp: float | None = None,
) -> PacketInfo:
    return PacketInfo(
        packet_number=number,
        timestamp=float(number) if timestamp is None else timestamp,
        source_ip=source_ip,
        destination_ip=destination_ip,
        protocol=transport_protocol,
        network_layer=network_layer,
        transport_protocol=transport_protocol,
        length=84,
        icmp_type=icmp_type,
        icmp_code=0,
        icmp_identifier=identifier,
        icmp_sequence=sequence,
    )


def _events_by_type(packets: list[PacketInfo]) -> dict[str, list]:
    result = reconstruct_events(packets, build_conversations(packets))
    grouped: dict[str, list] = {}
    for event in result.events:
        grouped.setdefault(event.event_type, []).append(event)
    return grouped


def test_dns_query_response_is_correlated_with_response_time() -> None:
    packets = [
        _dns_packet(
            1,
            "192.0.2.10",
            "192.0.2.53",
            53000,
            53,
            transaction_id=0x1234,
            is_response=False,
            timestamp=10.0,
        ),
        _dns_packet(
            2,
            "192.0.2.53",
            "192.0.2.10",
            53,
            53000,
            transaction_id=0x1234,
            is_response=True,
            answer_count=1,
            timestamp=10.025,
        ),
    ]

    event = _events_by_type(packets)["dns_transaction_matched"][0]

    assert event.status == "matched"
    assert event.directionality == "bidirectional"
    assert event.evidence.packet_numbers == [1, 2]
    assert event.evidence.payload_packet_numbers == [1, 2]
    assert event.attributes["query_name"] == "example.test"
    assert event.attributes["query_type_name"] == "A"
    assert event.attributes["response_code_name"] == "NOERROR"
    assert event.attributes["answer_count"] == 1
    assert event.attributes["response_time_ms"] == 25.0


def test_dns_retransmitted_queries_share_one_matched_transaction() -> None:
    packets = [
        _dns_packet(
            1,
            "192.0.2.10",
            "192.0.2.53",
            53000,
            53,
            transaction_id=10,
            is_response=False,
            timestamp=1.0,
        ),
        _dns_packet(
            2,
            "192.0.2.10",
            "192.0.2.53",
            53000,
            53,
            transaction_id=10,
            is_response=False,
            timestamp=1.5,
        ),
        _dns_packet(
            3,
            "192.0.2.53",
            "192.0.2.10",
            53,
            53000,
            transaction_id=10,
            is_response=True,
            timestamp=1.75,
        ),
    ]

    events = _events_by_type(packets)
    event = events["dns_transaction_matched"][0]

    assert "dns_query_unanswered" not in events
    assert event.evidence.packet_numbers == [1, 2, 3]
    assert event.attributes["query_packet_numbers"] == [1, 2]
    assert event.attributes["query_attempt_count"] == 2


def test_unanswered_dns_query_is_preserved() -> None:
    packets = [
        _dns_packet(
            5,
            "192.0.2.10",
            "192.0.2.53",
            53001,
            53,
            transaction_id=20,
            is_response=False,
        )
    ]

    event = _events_by_type(packets)["dns_query_unanswered"][0]

    assert event.status == "unmatched"
    assert event.directionality == "unidirectional"
    assert event.evidence.packet_numbers == [5]
    assert "no matching response" in event.summary


def test_dns_response_without_query_is_preserved() -> None:
    packets = [
        _dns_packet(
            8,
            "192.0.2.53",
            "192.0.2.10",
            53,
            53002,
            transaction_id=30,
            is_response=True,
            response_code=3,
        )
    ]

    event = _events_by_type(packets)["dns_response_without_query"][0]

    assert event.status == "unmatched"
    assert event.attributes["response_code_name"] == "NXDOMAIN"
    assert event.evidence.packet_numbers == [8]


def test_icmp_echo_request_reply_is_correlated() -> None:
    packets = [
        _icmp_packet(
            10,
            "192.0.2.10",
            "198.51.100.20",
            icmp_type=8,
            identifier=77,
            sequence=4,
            timestamp=20.0,
        ),
        _icmp_packet(
            11,
            "198.51.100.20",
            "192.0.2.10",
            icmp_type=0,
            identifier=77,
            sequence=4,
            timestamp=20.012,
        ),
    ]

    event = _events_by_type(packets)["icmp_echo_matched"][0]

    assert event.status == "matched"
    assert event.directionality == "bidirectional"
    assert event.evidence.packet_numbers == [10, 11]
    assert event.attributes["identifier"] == 77
    assert event.attributes["sequence"] == 4
    assert event.attributes["response_time_ms"] == 12.0


def test_unanswered_icmp_echo_request_is_preserved() -> None:
    packets = [
        _icmp_packet(
            20,
            "192.0.2.10",
            "198.51.100.20",
            icmp_type=8,
            identifier=88,
            sequence=1,
        )
    ]

    event = _events_by_type(packets)["icmp_echo_request_unanswered"][0]

    assert event.status == "unmatched"
    assert event.evidence.packet_numbers == [20]
    assert "no matching reply" in event.summary


def test_orphan_icmpv6_echo_reply_is_preserved() -> None:
    packets = [
        _icmp_packet(
            30,
            "2001:db8::20",
            "2001:db8::10",
            icmp_type=129,
            identifier=99,
            sequence=2,
            transport_protocol="ICMPv6",
            network_layer="IPv6",
        )
    ]

    event = _events_by_type(packets)[
        "icmp_echo_reply_without_request"
    ][0]

    assert event.protocol == "ICMPv6"
    assert event.status == "unmatched"
    assert event.attributes["network_layer"] == "IPv6"
    assert event.evidence.packet_numbers == [30]
