from __future__ import annotations

from collections import Counter, defaultdict
import hashlib
from typing import Iterable

from backend.app.models.packet_info import PacketInfo
from backend.app.models.reconstructed_event import PacketEvidence, ReconstructedEvent


_FINAL_RESPONSE_MIN = 200
_SUCCESS_RESPONSE_MIN = 200
_SUCCESS_RESPONSE_MAX = 299


def _endpoint(ip: str, port: int | None) -> str:
    if port is None:
        return ip
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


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


def _event_id(event_type: str, packets: list[PacketInfo], identity: str) -> str:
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


def _reverse_direction(first: PacketInfo, candidate: PacketInfo) -> bool:
    return (
        candidate.source_ip == first.destination_ip
        and candidate.source_port == first.destination_port
        and candidate.destination_ip == first.source_ip
        and candidate.destination_port == first.source_port
    )


def _directionality(packets: list[PacketInfo]) -> str:
    ordered = _ordered(packets)
    first = ordered[0]
    return (
        "bidirectional"
        if any(_reverse_direction(first, packet) for packet in ordered[1:])
        else "unidirectional"
    )


def _transaction_key(packet: PacketInfo) -> tuple[str, int, str] | None:
    if (
        not packet.sip_call_id
        or packet.sip_cseq_number is None
        or not packet.sip_cseq_method
    ):
        return None
    return (
        packet.sip_call_id,
        packet.sip_cseq_number,
        packet.sip_cseq_method.upper(),
    )


def _response_codes(responses: list[PacketInfo]) -> list[int]:
    return [
        packet.sip_status_code
        for packet in responses
        if packet.sip_status_code is not None
    ]


def _final_responses(responses: list[PacketInfo]) -> list[PacketInfo]:
    return [
        packet
        for packet in responses
        if packet.sip_status_code is not None
        and packet.sip_status_code >= _FINAL_RESPONSE_MIN
    ]


def _successful_final(responses: list[PacketInfo]) -> PacketInfo | None:
    return next(
        (
            packet
            for packet in _final_responses(responses)
            if packet.sip_status_code is not None
            and _SUCCESS_RESPONSE_MIN
            <= packet.sip_status_code
            <= _SUCCESS_RESPONSE_MAX
        ),
        None,
    )


def _transaction_event(
    key: tuple[str, int, str],
    requests: list[PacketInfo],
    responses: list[PacketInfo],
) -> ReconstructedEvent:
    call_id, cseq_number, method = key
    ordered_requests = _ordered(requests)
    ordered_responses = _ordered(responses)
    packets = _ordered([*ordered_requests, *ordered_responses])
    request = ordered_requests[0]
    finals = _final_responses(ordered_responses)
    final = finals[0] if finals else None
    response_codes = _response_codes(ordered_responses)
    evidence = _evidence(packets, payload_packets=packets)

    if final is not None:
        status = "matched"
        event_type = "sip_transaction_matched"
        title = f"SIP {method} transaction matched"
        response_time_ms = round(
            (final.timestamp - request.timestamp) * 1000,
            3,
        )
        final_text = f"{final.sip_status_code}"
        if final.sip_reason_phrase:
            final_text = f"{final_text} {final.sip_reason_phrase}"
        summary = (
            f"Matched SIP {method} CSeq {cseq_number} for Call-ID "
            f"{call_id}. Observed {len(ordered_requests)} request packet(s) "
            f"and response code(s) {', '.join(map(str, response_codes))}; "
            f"final response {final_text} arrived after "
            f"{response_time_ms} ms."
        )
    else:
        status = "incomplete"
        event_type = "sip_transaction_provisional"
        title = f"SIP {method} transaction has no final response"
        response_time_ms = None
        summary = (
            f"Observed SIP {method} CSeq {cseq_number} for Call-ID "
            f"{call_id} with provisional response code(s) "
            f"{', '.join(map(str, response_codes))}, but no final response "
            "was present in the analyzed capture."
        )

    return ReconstructedEvent(
        event_id=_event_id(event_type, packets, "|".join(map(str, key))),
        event_type=event_type,
        category="signaling",
        status=status,
        confidence="confirmed",
        classification_scope="transaction",
        start_time=packets[0].timestamp,
        end_time=packets[-1].timestamp,
        source_ip=request.source_ip,
        destination_ip=request.destination_ip,
        source_port=request.source_port,
        destination_port=request.destination_port,
        protocol="SIP",
        directionality=_directionality(packets),
        title=title,
        summary=summary,
        evidence=evidence,
        attributes={
            "call_id": call_id,
            "cseq_number": cseq_number,
            "method": method,
            "request_uri": request.sip_request_uri,
            "request_packet_numbers": [
                packet.packet_number for packet in ordered_requests
            ],
            "response_packet_numbers": [
                packet.packet_number for packet in ordered_responses
            ],
            "request_attempt_count": len(ordered_requests),
            "response_count": len(ordered_responses),
            "response_codes": response_codes,
            "provisional_response_codes": [
                code for code in response_codes if code < _FINAL_RESPONSE_MIN
            ],
            "final_response_codes": [
                code for code in response_codes if code >= _FINAL_RESPONSE_MIN
            ],
            "final_status_code": (
                final.sip_status_code if final is not None else None
            ),
            "final_reason_phrase": (
                final.sip_reason_phrase if final is not None else None
            ),
            "response_time_ms": response_time_ms,
            "from": request.sip_from,
            "to": request.sip_to,
            "content_type": request.sip_content_type,
            "via_branches": sorted(
                {
                    packet.sip_via_branch
                    for packet in packets
                    if packet.sip_via_branch
                }
            ),
        },
    )


def _unanswered_transaction_event(
    key: tuple[str, int, str],
    requests: list[PacketInfo],
) -> ReconstructedEvent:
    call_id, cseq_number, method = key
    ordered = _ordered(requests)
    request = ordered[0]
    evidence = _evidence(ordered, payload_packets=ordered)
    return ReconstructedEvent(
        event_id=_event_id(
            "sip_request_unanswered",
            ordered,
            "|".join(map(str, key)),
        ),
        event_type="sip_request_unanswered",
        category="signaling",
        status="unmatched",
        confidence="confirmed",
        classification_scope="transaction",
        start_time=ordered[0].timestamp,
        end_time=ordered[-1].timestamp,
        source_ip=request.source_ip,
        destination_ip=request.destination_ip,
        source_port=request.source_port,
        destination_port=request.destination_port,
        protocol="SIP",
        directionality="unidirectional",
        title=f"SIP {method} request unanswered in capture",
        summary=(
            f"Observed {len(ordered)} SIP {method} request packet(s) for "
            f"Call-ID {call_id}, CSeq {cseq_number}, but no matching SIP "
            "response was present in the analyzed capture."
        ),
        evidence=evidence,
        attributes={
            "call_id": call_id,
            "cseq_number": cseq_number,
            "method": method,
            "request_uri": request.sip_request_uri,
            "request_packet_numbers": evidence.packet_numbers,
            "request_attempt_count": len(ordered),
            "from": request.sip_from,
            "to": request.sip_to,
        },
    )


def _orphan_response_event(
    key: tuple[str, int, str],
    responses: list[PacketInfo],
) -> ReconstructedEvent:
    call_id, cseq_number, method = key
    ordered = _ordered(responses)
    response = ordered[0]
    codes = _response_codes(ordered)
    evidence = _evidence(ordered, payload_packets=ordered)
    return ReconstructedEvent(
        event_id=_event_id(
            "sip_response_without_request",
            ordered,
            "|".join(map(str, key)),
        ),
        event_type="sip_response_without_request",
        category="signaling",
        status="unmatched",
        confidence="confirmed",
        classification_scope="transaction",
        start_time=ordered[0].timestamp,
        end_time=ordered[-1].timestamp,
        source_ip=response.source_ip,
        destination_ip=response.destination_ip,
        source_port=response.source_port,
        destination_port=response.destination_port,
        protocol="SIP",
        directionality="unidirectional",
        title="SIP response without observed request",
        summary=(
            f"Observed SIP response code(s) {', '.join(map(str, codes))} "
            f"for {method} CSeq {cseq_number}, Call-ID {call_id}, but the "
            "matching request was not present in the analyzed capture."
        ),
        evidence=evidence,
        attributes={
            "call_id": call_id,
            "cseq_number": cseq_number,
            "method": method,
            "response_codes": codes,
            "response_packet_numbers": evidence.packet_numbers,
        },
    )


def _ack_event(packet: PacketInfo) -> ReconstructedEvent:
    evidence = _evidence([packet], payload_packets=[packet])
    call_id = packet.sip_call_id or "unknown Call-ID"
    cseq_number = packet.sip_cseq_number
    return ReconstructedEvent(
        event_id=_event_id(
            "sip_ack_observed",
            [packet],
            f"{call_id}|{cseq_number}",
        ),
        event_type="sip_ack_observed",
        category="signaling",
        status="observed",
        confidence="confirmed",
        classification_scope="transaction",
        start_time=packet.timestamp,
        end_time=packet.timestamp,
        source_ip=packet.source_ip,
        destination_ip=packet.destination_ip,
        source_port=packet.source_port,
        destination_port=packet.destination_port,
        protocol="SIP",
        directionality="unidirectional",
        title="SIP ACK observed",
        summary=(
            f"Observed SIP ACK CSeq {cseq_number} for Call-ID {call_id}. "
            "ACK does not normally receive a SIP response, so it is not "
            "reported as an unanswered request."
        ),
        evidence=evidence,
        attributes={
            "call_id": packet.sip_call_id,
            "cseq_number": cseq_number,
            "method": "ACK",
            "request_uri": packet.sip_request_uri,
            "from": packet.sip_from,
            "to": packet.sip_to,
        },
    )


def _uncorrelated_message_event(packet: PacketInfo) -> ReconstructedEvent:
    evidence = _evidence([packet], payload_packets=[packet])
    if packet.sip_is_response:
        message = f"response {packet.sip_status_code or 'unknown'}"
    else:
        message = packet.sip_method or "request"
    return ReconstructedEvent(
        event_id=_event_id(
            "sip_message_observed",
            [packet],
            f"packet-{packet.packet_number}",
        ),
        event_type="sip_message_observed",
        category="signaling",
        status="observed",
        confidence="confirmed",
        classification_scope="packet",
        start_time=packet.timestamp,
        end_time=packet.timestamp,
        source_ip=packet.source_ip,
        destination_ip=packet.destination_ip,
        source_port=packet.source_port,
        destination_port=packet.destination_port,
        protocol="SIP",
        directionality="unidirectional",
        title="SIP message observed",
        summary=(
            f"Observed SIP {message} in packet {packet.packet_number}, but "
            "Call-ID or CSeq metadata was unavailable for transaction "
            "correlation."
        ),
        evidence=evidence,
        attributes={
            "call_id": packet.sip_call_id,
            "cseq_number": packet.sip_cseq_number,
            "cseq_method": packet.sip_cseq_method,
            "method": packet.sip_method,
            "status_code": packet.sip_status_code,
        },
    )


def _dtmf_event(
    key: tuple[str, int, str],
    requests: list[PacketInfo],
    responses: list[PacketInfo],
) -> ReconstructedEvent:
    call_id, cseq_number, _ = key
    ordered_requests = _ordered(requests)
    ordered_responses = _ordered(responses)
    packets = _ordered([*ordered_requests, *ordered_responses])
    request = next(
        packet for packet in ordered_requests if packet.sip_dtmf_signal
    )
    finals = _final_responses(ordered_responses)
    successful = _successful_final(ordered_responses)
    evidence = _evidence(packets, payload_packets=ordered_requests)

    if successful is not None:
        status = "matched"
        outcome = (
            f"A matching {successful.sip_status_code} "
            f"{successful.sip_reason_phrase or ''} response was observed "
            f"after {round((successful.timestamp - request.timestamp) * 1000, 3)} ms."
        ).replace("  ", " ")
    elif finals:
        status = "matched"
        final = finals[0]
        outcome = (
            f"A final {final.sip_status_code} "
            f"{final.sip_reason_phrase or ''} response was observed."
        ).replace("  ", " ")
    elif ordered_responses:
        status = "incomplete"
        outcome = "Only provisional SIP responses were present."
    else:
        status = "unmatched"
        outcome = "No matching SIP response was present in the capture."

    duration_text = (
        f" for {request.sip_dtmf_duration_ms} ms"
        if request.sip_dtmf_duration_ms is not None
        else ""
    )
    return ReconstructedEvent(
        event_id=_event_id(
            "sip_dtmf_relay",
            packets,
            f"{call_id}|{cseq_number}|{request.sip_dtmf_signal}",
        ),
        event_type="sip_dtmf_relay",
        category="signaling",
        status=status,
        confidence="confirmed",
        classification_scope="transaction",
        start_time=packets[0].timestamp,
        end_time=packets[-1].timestamp,
        source_ip=request.source_ip,
        destination_ip=request.destination_ip,
        source_port=request.source_port,
        destination_port=request.destination_port,
        protocol="SIP",
        directionality=_directionality(packets),
        title=f"SIP INFO carried DTMF signal {request.sip_dtmf_signal}",
        summary=(
            f"SIP INFO CSeq {cseq_number} carried DTMF signal "
            f"{request.sip_dtmf_signal}{duration_text} using "
            f"{request.sip_content_type}. {outcome}"
        ),
        evidence=evidence,
        attributes={
            "call_id": call_id,
            "cseq_number": cseq_number,
            "method": "INFO",
            "signal": request.sip_dtmf_signal,
            "duration_ms": request.sip_dtmf_duration_ms,
            "content_type": request.sip_content_type,
            "request_packet_numbers": [
                packet.packet_number for packet in ordered_requests
            ],
            "response_packet_numbers": [
                packet.packet_number for packet in ordered_responses
            ],
            "final_status_code": (
                finals[0].sip_status_code if finals else None
            ),
            "acknowledged": successful is not None,
        },
    )


def _call_event(
    call_id: str,
    packets: list[PacketInfo],
    transaction_groups: dict[
        tuple[str, int, str], tuple[list[PacketInfo], list[PacketInfo]]
    ],
) -> ReconstructedEvent:
    ordered = _ordered(packets)
    first = ordered[0]
    requests = [packet for packet in ordered if packet.sip_is_response is False]
    responses = [packet for packet in ordered if packet.sip_is_response is True]
    method_counts = Counter(
        packet.sip_method for packet in requests if packet.sip_method
    )
    response_code_counts = Counter(
        packet.sip_status_code
        for packet in responses
        if packet.sip_status_code is not None
    )
    ack_cseqs = {
        packet.sip_cseq_number
        for packet in requests
        if packet.sip_method == "ACK" and packet.sip_cseq_number is not None
    }

    established_invite_cseqs: list[int] = []
    rejected_invite_cseqs: list[int] = []
    completed_bye_cseqs: list[int] = []
    for key, (_, grouped_responses) in transaction_groups.items():
        _, cseq_number, method = key
        finals = _final_responses(grouped_responses)
        if method == "INVITE":
            if _successful_final(grouped_responses) and cseq_number in ack_cseqs:
                established_invite_cseqs.append(cseq_number)
            elif any(
                packet.sip_status_code is not None
                and packet.sip_status_code >= 300
                for packet in finals
            ):
                rejected_invite_cseqs.append(cseq_number)
        if method == "BYE" and _successful_final(grouped_responses):
            completed_bye_cseqs.append(cseq_number)

    if established_invite_cseqs:
        setup_status = "established"
    elif method_counts.get("INVITE", 0) and rejected_invite_cseqs:
        setup_status = "rejected"
    elif method_counts.get("INVITE", 0):
        setup_status = "incomplete"
    else:
        setup_status = "not_observed"

    if completed_bye_cseqs:
        termination_status = "completed"
    elif method_counts.get("BYE", 0):
        termination_status = "attempted"
    else:
        termination_status = "not_observed"

    dtmf_transactions: dict[tuple[int | None, str | None], PacketInfo] = {}
    for packet in requests:
        if packet.sip_dtmf_signal is None:
            continue
        dtmf_transactions.setdefault(
            (packet.sip_cseq_number, packet.sip_cseq_method),
            packet,
        )
    dtmf_requests = list(dtmf_transactions.values())
    dtmf_signals = [packet.sip_dtmf_signal for packet in dtmf_requests]

    if setup_status == "established":
        setup_text = (
            "At least one INVITE transaction received a successful final "
            "response and a corresponding ACK."
        )
    elif setup_status == "rejected":
        setup_text = "Observed INVITE signaling ended in a rejection response."
    elif setup_status == "incomplete":
        setup_text = (
            "INVITE signaling was present, but successful setup with ACK was "
            "not fully observed."
        )
    else:
        setup_text = "The capture did not include an INVITE setup sequence."

    if termination_status == "completed":
        termination_text = "A successful BYE transaction was captured."
        status = "matched"
    elif termination_status == "attempted":
        termination_text = (
            "A BYE request was observed, but successful termination was not "
            "fully captured."
        )
        status = "incomplete"
    else:
        termination_text = (
            "No BYE transaction was captured, so the complete call lifetime "
            "cannot be established from this capture."
        )
        status = "incomplete" if method_counts.get("INVITE", 0) else "observed"

    dtmf_text = (
        f" Reconstructed {len(dtmf_requests)} SIP INFO DTMF event(s): "
        f"{', '.join(signal for signal in dtmf_signals if signal)}."
        if dtmf_requests
        else ""
    )
    evidence = _evidence(ordered, payload_packets=ordered)

    return ReconstructedEvent(
        event_id=_event_id("sip_call_observed", ordered, call_id),
        event_type="sip_call_observed",
        category="signaling",
        status=status,
        confidence="confirmed",
        classification_scope="transaction",
        start_time=ordered[0].timestamp,
        end_time=ordered[-1].timestamp,
        source_ip=first.source_ip,
        destination_ip=first.destination_ip,
        source_port=first.source_port,
        destination_port=first.destination_port,
        protocol="SIP",
        directionality=_directionality(ordered),
        title="SIP call signaling reconstructed",
        summary=(
            f"Reconstructed {len(ordered)} SIP message packet(s) for Call-ID "
            f"{call_id}. {setup_text}{dtmf_text} {termination_text}"
        ),
        evidence=evidence,
        attributes={
            "call_id": call_id,
            "message_packet_count": len(ordered),
            "request_packet_count": len(requests),
            "response_packet_count": len(responses),
            "request_method_counts": dict(sorted(method_counts.items())),
            "response_code_counts": {
                str(code): count
                for code, count in sorted(response_code_counts.items())
            },
            "setup_status": setup_status,
            "termination_status": termination_status,
            "established_invite_cseqs": sorted(established_invite_cseqs),
            "rejected_invite_cseqs": sorted(rejected_invite_cseqs),
            "completed_bye_cseqs": sorted(completed_bye_cseqs),
            "ack_cseqs": sorted(ack_cseqs),
            "dtmf_event_count": len(dtmf_requests),
            "dtmf_signals": dtmf_signals,
            "from": next(
                (packet.sip_from for packet in ordered if packet.sip_from),
                None,
            ),
            "to": next(
                (packet.sip_to for packet in ordered if packet.sip_to),
                None,
            ),
            "user_agents": sorted(
                {
                    packet.sip_user_agent
                    for packet in ordered
                    if packet.sip_user_agent
                }
            ),
            "servers": sorted(
                {
                    packet.sip_server
                    for packet in ordered
                    if packet.sip_server
                }
            ),
        },
    )


def reconstruct_sip_events(
    packets: list[PacketInfo],
) -> list[ReconstructedEvent]:
    """Reconstruct SIP transactions, dialog-level activity and DTMF INFO.

    Only packet-contained SIP messages with a decoded start line are used.
    The result never assumes TCP reassembly or a complete call lifetime when
    setup or termination signaling is absent from the capture.
    """
    sip_packets = _ordered(
        packet for packet in packets if packet.sip_is_response is not None
    )
    if not sip_packets:
        return []

    requests_by_key: dict[tuple[str, int, str], list[PacketInfo]] = defaultdict(list)
    responses_by_key: dict[tuple[str, int, str], list[PacketInfo]] = defaultdict(list)
    uncorrelated: list[PacketInfo] = []
    ack_packets: list[PacketInfo] = []

    for packet in sip_packets:
        key = _transaction_key(packet)
        if key is None:
            uncorrelated.append(packet)
            continue
        if packet.sip_is_response:
            responses_by_key[key].append(packet)
        elif packet.sip_method == "ACK":
            ack_packets.append(packet)
        else:
            requests_by_key[key].append(packet)

    events: list[ReconstructedEvent] = []
    transaction_groups: dict[
        tuple[str, int, str], tuple[list[PacketInfo], list[PacketInfo]]
    ] = {}
    keys = sorted(set(requests_by_key) | set(responses_by_key))
    for key in keys:
        requests = requests_by_key.get(key, [])
        responses = responses_by_key.get(key, [])
        transaction_groups[key] = (requests, responses)
        if requests and responses:
            events.append(_transaction_event(key, requests, responses))
        elif requests:
            events.append(_unanswered_transaction_event(key, requests))
        else:
            events.append(_orphan_response_event(key, responses))

        if any(packet.sip_dtmf_signal for packet in requests):
            events.append(_dtmf_event(key, requests, responses))

    events.extend(_ack_event(packet) for packet in ack_packets)
    events.extend(_uncorrelated_message_event(packet) for packet in uncorrelated)

    calls: dict[str, list[PacketInfo]] = defaultdict(list)
    for packet in sip_packets:
        if packet.sip_call_id:
            calls[packet.sip_call_id].append(packet)

    for call_id in sorted(calls):
        call_transactions = {
            key: group
            for key, group in transaction_groups.items()
            if key[0] == call_id
        }
        events.append(
            _call_event(call_id, calls[call_id], call_transactions)
        )

    return sorted(
        events,
        key=lambda event: (
            event.start_time,
            event.evidence.first_packet_number,
            event.event_type,
            event.event_id,
        ),
    )
