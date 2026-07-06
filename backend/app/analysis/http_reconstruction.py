from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from typing import Iterable

from backend.app.models.conversation import Conversation
from backend.app.models.packet_info import PacketInfo
from backend.app.models.reconstructed_event import PacketEvidence, ReconstructedEvent


_FINAL_RESPONSE_MIN = 200
_NO_BODY_STATUS_CODES = {204, 304}


@dataclass
class _HttpMessage:
    start: PacketInfo
    packets: list[PacketInfo] = field(default_factory=list)
    body_packets: list[PacketInfo] = field(default_factory=list)
    body_bytes_captured: int = 0
    complete: bool = False
    incomplete_reason: str | None = None

    @property
    def is_response(self) -> bool:
        return bool(self.start.http_is_response)


def _ordered(packets: Iterable[PacketInfo]) -> list[PacketInfo]:
    return sorted(
        packets,
        key=lambda packet: (packet.packet_number, packet.timestamp),
    )


def _ordered_unique(values: Iterable[int]) -> list[int]:
    return sorted(set(values))


def _evidence(
    packets: list[PacketInfo],
    *,
    payload_packets: list[PacketInfo] | None = None,
) -> PacketEvidence:
    ordered = _ordered(packets)
    packet_numbers = _ordered_unique(
        packet.packet_number for packet in ordered
    )
    payload_numbers = _ordered_unique(
        packet.packet_number for packet in (payload_packets or [])
    )
    return PacketEvidence(
        packet_numbers=packet_numbers,
        payload_packet_numbers=payload_numbers,
        packet_count=len(packet_numbers),
        first_packet_number=packet_numbers[0],
        last_packet_number=packet_numbers[-1],
    )


def _event_id(
    event_type: str,
    packets: list[PacketInfo],
    identity: str,
) -> str:
    ordered = _ordered(packets)
    material = "|".join(
        [
            event_type,
            identity,
            ",".join(str(packet.packet_number) for packet in ordered),
        ]
    )
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]
    return f"{event_type.replace('_', '-')}-{digest}"


def _content_type_base(value: str | None) -> str | None:
    if value is None:
        return None
    return value.split(";", 1)[0].strip().lower() or None


def _is_cmp(message: _HttpMessage) -> bool:
    return _content_type_base(message.start.http_content_type) == (
        "application/pkixcmp"
    )


def _response_has_no_body(packet: PacketInfo) -> bool:
    code = packet.http_status_code
    return code is not None and (
        100 <= code < 200 or code in _NO_BODY_STATUS_CODES
    )


def _initial_message(packet: PacketInfo) -> _HttpMessage:
    message = _HttpMessage(start=packet, packets=[packet])

    if not packet.http_header_complete:
        message.incomplete_reason = "HTTP header block was incomplete"
        return message

    expected = packet.http_content_length
    in_packet = packet.http_body_bytes_in_packet
    if in_packet > 0:
        message.body_packets.append(packet)

    if expected is not None:
        message.body_bytes_captured = min(in_packet, expected)
        message.complete = message.body_bytes_captured >= expected
        if not message.complete:
            message.incomplete_reason = "HTTP body was incomplete"
        return message

    transfer_encoding = (packet.http_transfer_encoding or "").lower()
    if "chunked" in transfer_encoding:
        message.incomplete_reason = (
            "chunked HTTP body reconstruction is not implemented"
        )
        return message

    if packet.http_is_response:
        message.complete = _response_has_no_body(packet)
        if not message.complete:
            message.incomplete_reason = (
                "response body length was not delimited in the capture"
            )
    else:
        message.complete = True

    return message


def _same_direction(first: PacketInfo, candidate: PacketInfo) -> bool:
    return (
        candidate.source_ip == first.source_ip
        and candidate.source_port == first.source_port
        and candidate.destination_ip == first.destination_ip
        and candidate.destination_port == first.destination_port
    )


def _assemble_messages(session_packets: list[PacketInfo]) -> list[_HttpMessage]:
    payload_packets = [
        packet
        for packet in _ordered(session_packets)
        if packet.tcp_payload_bytes > 0
    ]
    messages: list[_HttpMessage] = []
    consumed_continuations: set[int] = set()

    for index, packet in enumerate(payload_packets):
        if packet.packet_number in consumed_continuations:
            continue
        if packet.http_is_response is None:
            continue

        message = _initial_message(packet)
        expected_length = packet.http_content_length
        if (
            expected_length is None
            or message.complete
            or not packet.http_header_complete
        ):
            messages.append(message)
            continue

        expected_sequence = (
            (packet.tcp_sequence + packet.tcp_payload_bytes) % (2**32)
            if packet.tcp_sequence is not None
            else None
        )

        for candidate in payload_packets[index + 1 :]:
            if not _same_direction(packet, candidate):
                continue
            if candidate.http_is_response is not None:
                break

            if expected_sequence is not None and candidate.tcp_sequence is not None:
                if candidate.tcp_sequence != expected_sequence:
                    message.incomplete_reason = (
                        "TCP payload gap or out-of-order continuation prevented "
                        "complete HTTP body reconstruction"
                    )
                    break

            remaining = expected_length - message.body_bytes_captured
            if remaining <= 0:
                break

            captured = min(candidate.tcp_payload_bytes, remaining)
            if captured <= 0:
                continue

            message.packets.append(candidate)
            message.body_packets.append(candidate)
            message.body_bytes_captured += captured
            consumed_continuations.add(candidate.packet_number)

            if candidate.tcp_sequence is not None:
                expected_sequence = (
                    candidate.tcp_sequence + candidate.tcp_payload_bytes
                ) % (2**32)

            if message.body_bytes_captured >= expected_length:
                message.complete = True
                message.incomplete_reason = None
                break

        messages.append(message)

    return messages


def _message_attributes(prefix: str, message: _HttpMessage) -> dict:
    start = message.start
    return {
        f"{prefix}_header_packet_number": start.packet_number,
        f"{prefix}_packet_numbers": [
            packet.packet_number for packet in _ordered(message.packets)
        ],
        f"{prefix}_body_packet_numbers": [
            packet.packet_number for packet in _ordered(message.body_packets)
        ],
        f"{prefix}_content_type": start.http_content_type,
        f"{prefix}_content_length": start.http_content_length,
        f"{prefix}_body_bytes_captured": message.body_bytes_captured,
        f"{prefix}_message_complete": message.complete,
        f"{prefix}_incomplete_reason": message.incomplete_reason,
    }


def _matched_event(
    conversation: Conversation,
    request: _HttpMessage,
    responses: list[_HttpMessage],
    *,
    session_index: int,
) -> ReconstructedEvent:
    final = next(
        response
        for response in responses
        if (response.start.http_status_code or 0) >= _FINAL_RESPONSE_MIN
    )
    provisional = [
        response
        for response in responses
        if (response.start.http_status_code or 0) < _FINAL_RESPONSE_MIN
    ]
    packets = _ordered(
        [
            *request.packets,
            *(packet for response in responses for packet in response.packets),
        ]
    )
    payload_packets = [
        packet for packet in packets if packet.tcp_payload_bytes > 0
    ]
    evidence = _evidence(packets, payload_packets=payload_packets)
    method = request.start.http_method or "HTTP request"
    target = request.start.http_request_target or "unspecified target"
    status_code = final.start.http_status_code
    reason = final.start.http_reason_phrase
    status_text = f"{status_code}" + (f" {reason}" if reason else "")
    response_time_ms = round(
        (final.start.timestamp - request.start.timestamp) * 1000,
        3,
    )
    cmp_transaction = _is_cmp(request) or _is_cmp(final)
    protocol = "CMP over HTTP" if cmp_transaction else "HTTP"

    return ReconstructedEvent(
        event_id=_event_id(
            "http_transaction_matched",
            packets,
            f"{session_index}|{method}|{target}|{status_code}",
        ),
        event_type="http_transaction_matched",
        category="application",
        status="matched",
        confidence="confirmed",
        classification_scope="transaction",
        start_time=packets[0].timestamp,
        end_time=packets[-1].timestamp,
        source_ip=request.start.source_ip,
        destination_ip=request.start.destination_ip,
        source_port=request.start.source_port,
        destination_port=request.start.destination_port,
        protocol=protocol,
        directionality="bidirectional",
        title=f"HTTP {method} received {status_text}",
        summary=(
            f"Matched HTTP {method} {target} with final response "
            f"{status_text} after {response_time_ms} ms. Request and "
            "response body completeness are reported separately from "
            "transaction correlation."
        ),
        evidence=evidence,
        attributes={
            "tcp_session_index": session_index,
            "method": method,
            "request_target": target,
            "http_version": request.start.http_version,
            "host": request.start.http_host,
            "response_status_code": status_code,
            "response_reason_phrase": reason,
            "response_time_ms": response_time_ms,
            "provisional_status_codes": [
                response.start.http_status_code for response in provisional
            ],
            "cmp_content_type_observed": cmp_transaction,
            **_message_attributes("request", request),
            **_message_attributes("response", final),
        },
    )


def _cmp_event(
    request: _HttpMessage,
    final: _HttpMessage,
    *,
    session_index: int,
) -> ReconstructedEvent:
    packets = _ordered([*request.packets, *final.packets])
    body_packets = _ordered([*request.body_packets, *final.body_packets])
    evidence = _evidence(packets, payload_packets=body_packets)
    status_code = final.start.http_status_code
    method = request.start.http_method or "HTTP request"
    target = request.start.http_request_target or "unspecified target"
    matched_content_types = [
        content_type
        for content_type in (
            request.start.http_content_type,
            final.start.http_content_type,
        )
        if _content_type_base(content_type) == "application/pkixcmp"
    ]

    return ReconstructedEvent(
        event_id=_event_id(
            "cmp_http_transaction_matched",
            packets,
            f"{session_index}|{method}|{target}|{status_code}",
        ),
        event_type="cmp_http_transaction_matched",
        category="application",
        status="matched",
        confidence="confirmed",
        classification_scope="transaction",
        start_time=packets[0].timestamp,
        end_time=packets[-1].timestamp,
        source_ip=request.start.source_ip,
        destination_ip=request.start.destination_ip,
        source_port=request.start.source_port,
        destination_port=request.start.destination_port,
        protocol="CMP over HTTP",
        directionality="bidirectional",
        title="CMP-over-HTTP transaction matched",
        summary=(
            f"Matched HTTP {method} {target} with response {status_code}; "
            "application/pkixcmp content-type evidence was present. "
            "PacketLens reconstructed HTTP framing and packet evidence but "
            "did not decode the ASN.1 CMP message body."
        ),
        evidence=evidence,
        attributes={
            "tcp_session_index": session_index,
            "method": method,
            "request_target": target,
            "response_status_code": status_code,
            "content_types": matched_content_types,
            "request_body_packet_numbers": [
                packet.packet_number for packet in _ordered(request.body_packets)
            ],
            "response_body_packet_numbers": [
                packet.packet_number for packet in _ordered(final.body_packets)
            ],
            "request_body_complete": request.complete,
            "response_body_complete": final.complete,
            "cmp_payload_decoded": False,
        },
    )


def _unanswered_event(
    request: _HttpMessage,
    *,
    session_index: int,
) -> ReconstructedEvent:
    packets = _ordered(request.packets)
    payload_packets = [
        packet for packet in packets if packet.tcp_payload_bytes > 0
    ]
    evidence = _evidence(packets, payload_packets=payload_packets)
    method = request.start.http_method or "HTTP request"
    target = request.start.http_request_target or "unspecified target"
    return ReconstructedEvent(
        event_id=_event_id(
            "http_request_unanswered",
            packets,
            f"{session_index}|{method}|{target}",
        ),
        event_type="http_request_unanswered",
        category="application",
        status="unmatched",
        confidence="confirmed",
        classification_scope="transaction",
        start_time=packets[0].timestamp,
        end_time=packets[-1].timestamp,
        source_ip=request.start.source_ip,
        destination_ip=request.start.destination_ip,
        source_port=request.start.source_port,
        destination_port=request.start.destination_port,
        protocol=("CMP over HTTP" if _is_cmp(request) else "HTTP"),
        directionality="unidirectional",
        title=f"HTTP {method} has no captured response",
        summary=(
            f"Observed HTTP {method} {target}, but no final HTTP response "
            "was present in this captured TCP session."
        ),
        evidence=evidence,
        attributes={
            "tcp_session_index": session_index,
            "method": method,
            "request_target": target,
            "host": request.start.http_host,
            **_message_attributes("request", request),
        },
    )


def _orphan_response_event(
    response: _HttpMessage,
    *,
    session_index: int,
) -> ReconstructedEvent:
    packets = _ordered(response.packets)
    payload_packets = [
        packet for packet in packets if packet.tcp_payload_bytes > 0
    ]
    evidence = _evidence(packets, payload_packets=payload_packets)
    status_code = response.start.http_status_code
    reason = response.start.http_reason_phrase
    status_text = f"{status_code}" + (f" {reason}" if reason else "")
    return ReconstructedEvent(
        event_id=_event_id(
            "http_response_without_request",
            packets,
            f"{session_index}|{status_code}",
        ),
        event_type="http_response_without_request",
        category="application",
        status="unmatched",
        confidence="confirmed",
        classification_scope="transaction",
        start_time=packets[0].timestamp,
        end_time=packets[-1].timestamp,
        source_ip=response.start.source_ip,
        destination_ip=response.start.destination_ip,
        source_port=response.start.source_port,
        destination_port=response.start.destination_port,
        protocol=("CMP over HTTP" if _is_cmp(response) else "HTTP"),
        directionality="unidirectional",
        title="HTTP response without observed request",
        summary=(
            f"Observed HTTP response {status_text}, but the corresponding "
            "request was not present in this captured TCP session."
        ),
        evidence=evidence,
        attributes={
            "tcp_session_index": session_index,
            "response_status_code": status_code,
            "response_reason_phrase": reason,
            **_message_attributes("response", response),
        },
    )


def reconstruct_http_events(
    conversation: Conversation,
    session_packets: list[PacketInfo],
    *,
    session_index: int,
) -> list[ReconstructedEvent]:
    """Reconstruct packet-visible HTTP transactions for one TCP session.

    HTTP headers must start in a captured TCP payload. Content-Length bodies
    may continue across later contiguous TCP payload packets. Stream gaps,
    chunked bodies and close-delimited response bodies remain explicitly
    incomplete rather than being guessed.
    """
    messages = _assemble_messages(session_packets)
    if not messages:
        return []

    events: list[ReconstructedEvent] = []
    pending_requests: list[_HttpMessage] = []
    provisional_by_request: dict[int, list[_HttpMessage]] = {}

    for message in messages:
        if not message.is_response:
            pending_requests.append(message)
            provisional_by_request[id(message)] = []
            continue

        if not pending_requests:
            events.append(
                _orphan_response_event(message, session_index=session_index)
            )
            continue

        request = pending_requests[0]
        status_code = message.start.http_status_code or 0
        if status_code < _FINAL_RESPONSE_MIN:
            provisional_by_request[id(request)].append(message)
            continue

        pending_requests.pop(0)
        responses = [
            *provisional_by_request.pop(id(request), []),
            message,
        ]
        events.append(
            _matched_event(
                conversation,
                request,
                responses,
                session_index=session_index,
            )
        )
        if _is_cmp(request) or _is_cmp(message):
            events.append(
                _cmp_event(
                    request,
                    message,
                    session_index=session_index,
                )
            )

    for request in pending_requests:
        events.append(
            _unanswered_event(request, session_index=session_index)
        )

    return events
