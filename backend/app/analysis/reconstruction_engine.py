from collections import Counter, defaultdict
import hashlib
from typing import Iterable

from backend.app.analysis.conversation_engine import (
    conversation_key,
    conversation_key_for_packet,
)
from backend.app.models.conversation import Conversation
from backend.app.models.packet_info import PacketInfo
from backend.app.models.reconstructed_event import (
    PacketEvidence,
    ReconstructedEvent,
    ReconstructionResult,
    ReconstructionSummary,
)
from backend.app.analysis.http_reconstruction import reconstruct_http_events
from backend.app.analysis.sip_reconstruction import reconstruct_sip_events

ENGINE_VERSION = "2.8-final-reconstruction-regression"

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10


def _endpoint(ip: str, port: int | None) -> str:
    if port is None:
        return ip

    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def _flow_arrow(directionality: str) -> str:
    return "↔" if directionality == "bidirectional" else "→"


def _same_direction(
    packet: PacketInfo,
    source_ip: str,
    source_port: int | None,
    destination_ip: str,
    destination_port: int | None,
) -> bool:
    return (
        packet.source_ip == source_ip
        and packet.source_port == source_port
        and packet.destination_ip == destination_ip
        and packet.destination_port == destination_port
    )


def _reverse_direction(first: PacketInfo, candidate: PacketInfo) -> bool:
    return (
        candidate.source_ip == first.destination_ip
        and candidate.source_port == first.destination_port
        and candidate.destination_ip == first.source_ip
        and candidate.destination_port == first.source_port
    )


def _segment_directionality(packets: list[PacketInfo]) -> str:
    first = packets[0]
    return (
        "bidirectional"
        if any(_reverse_direction(first, packet) for packet in packets[1:])
        else "unidirectional"
    )


def _flags(packet: PacketInfo) -> int:
    return packet.tcp_flags or 0


def _has_flag(packet: PacketInfo, flag: int) -> bool:
    return bool(_flags(packet) & flag)


def _is_syn(packet: PacketInfo) -> bool:
    return _has_flag(packet, TCP_SYN) and not _has_flag(packet, TCP_ACK)


def _is_syn_ack(packet: PacketInfo) -> bool:
    return _has_flag(packet, TCP_SYN) and _has_flag(packet, TCP_ACK)


def _is_ack_without_syn(packet: PacketInfo) -> bool:
    return _has_flag(packet, TCP_ACK) and not _has_flag(packet, TCP_SYN)


def _sequence_ack_matches(
    acknowledged_packet: PacketInfo,
    acknowledgement_packet: PacketInfo,
    *,
    consumes_fin: bool = False,
) -> bool:
    sequence = acknowledged_packet.tcp_sequence
    acknowledgement = acknowledgement_packet.tcp_acknowledgement

    if sequence is None or acknowledgement is None:
        return True

    increment = acknowledged_packet.tcp_payload_bytes
    if _has_flag(acknowledged_packet, TCP_SYN):
        increment += 1
    if consumes_fin or _has_flag(acknowledged_packet, TCP_FIN):
        increment += 1

    expected = (sequence + increment) % (2**32)
    return acknowledgement == expected


def _ordered_unique(numbers: Iterable[int]) -> list[int]:
    return sorted(set(numbers))


def _evidence(
    packets: list[PacketInfo],
    *,
    payload_packets: list[PacketInfo] | None = None,
) -> PacketEvidence:
    ordered = sorted(
        packets,
        key=lambda packet: (packet.packet_number, packet.timestamp),
    )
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


def _stable_event_id(
    event_type: str,
    conversation: Conversation,
    packet_numbers: list[int],
) -> str:
    identity = "|".join(
        [
            event_type,
            conversation.source_ip,
            str(conversation.source_port),
            conversation.destination_ip,
            str(conversation.destination_port),
            conversation.protocol,
            str(packet_numbers[0]),
            str(packet_numbers[-1]),
        ]
    )
    digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:16]
    return f"{event_type.replace('_', '-')}-{digest}"


def _event_summary(conversation: Conversation) -> str:
    source = _endpoint(conversation.source_ip, conversation.source_port)
    destination = _endpoint(
        conversation.destination_ip,
        conversation.destination_port,
    )
    arrow = _flow_arrow(conversation.directionality)
    packet_word = "packet" if conversation.packet_count == 1 else "packets"

    return (
        f"Observed {conversation.packet_count} {packet_word} in the "
        f"{conversation.directionality} flow {source} {arrow} {destination}, "
        f"classified as {conversation.protocol}."
    )


def _flow_event(
    conversation: Conversation,
    packets: list[PacketInfo],
) -> ReconstructedEvent:
    ordered_packets = sorted(
        packets,
        key=lambda packet: (packet.packet_number, packet.timestamp),
    )
    payload_packets = [
        packet
        for packet in ordered_packets
        if packet.payload_protocol == conversation.protocol
    ]
    evidence = _evidence(
        ordered_packets,
        payload_packets=payload_packets,
    )

    return ReconstructedEvent(
        event_id=_stable_event_id(
            "flow_observed",
            conversation,
            evidence.packet_numbers,
        ),
        event_type="flow_observed",
        category="flow",
        status="observed",
        confidence="confirmed",
        classification_scope="flow",
        start_time=conversation.start_time,
        end_time=conversation.end_time,
        source_ip=conversation.source_ip,
        destination_ip=conversation.destination_ip,
        source_port=conversation.source_port,
        destination_port=conversation.destination_port,
        protocol=conversation.protocol,
        directionality=conversation.directionality,
        title=f"{conversation.protocol} flow observed",
        summary=_event_summary(conversation),
        evidence=evidence,
        attributes={
            "packet_count": conversation.packet_count,
            "total_bytes": conversation.total_bytes,
            "duration": conversation.duration,
            "forward_packet_count": conversation.forward_packet_count,
            "reverse_packet_count": conversation.reverse_packet_count,
            "payload_evidence_packet_count": len(payload_packets),
        },
    )



def _split_tcp_sessions(packets: list[PacketInfo]) -> list[list[PacketInfo]]:
    """Split a TCP 5-tuple into capture-visible session segments.

    A repeated bare SYN after traffic or termination starts a new session. SYN
    retransmissions with the same sequence number remain in the same segment.
    This avoids merging reused client ports into one reconstructed lifecycle.
    """

    ordered = sorted(
        packets,
        key=lambda packet: (packet.packet_number, packet.timestamp),
    )
    segments: list[list[PacketInfo]] = []
    current: list[PacketInfo] = []

    for packet in ordered:
        if _is_syn(packet) and current:
            first_syn = next(
                (candidate for candidate in current if _is_syn(candidate)),
                None,
            )
            is_syn_retransmission = (
                first_syn is not None
                and _same_direction(
                    packet,
                    first_syn.source_ip,
                    first_syn.source_port,
                    first_syn.destination_ip,
                    first_syn.destination_port,
                )
                and packet.tcp_sequence == first_syn.tcp_sequence
                and not any(
                    _is_syn_ack(candidate)
                    or _has_flag(candidate, TCP_FIN)
                    or _has_flag(candidate, TCP_RST)
                    or candidate.tcp_payload_bytes > 0
                    for candidate in current
                )
            )

            if not is_syn_retransmission:
                segments.append(current)
                current = []

        current.append(packet)

    if current:
        segments.append(current)

    return segments

def _find_handshake(
    packets: list[PacketInfo],
) -> tuple[PacketInfo | None, PacketInfo | None, PacketInfo | None]:
    first_partial: tuple[
        PacketInfo | None,
        PacketInfo | None,
        PacketInfo | None,
    ] = (None, None, None)

    for index, syn in enumerate(packets):
        if not _is_syn(syn):
            continue

        if first_partial[0] is None:
            first_partial = (syn, None, None)

        for syn_ack_index, candidate in enumerate(
            packets[index + 1 :],
            start=index + 1,
        ):
            if not _is_syn_ack(candidate):
                continue
            if not _reverse_direction(syn, candidate):
                continue
            if not _sequence_ack_matches(syn, candidate):
                continue

            if first_partial[1] is None:
                first_partial = (syn, candidate, None)

            for final_ack in packets[syn_ack_index + 1 :]:
                if not _is_ack_without_syn(final_ack):
                    continue
                if not _reverse_direction(candidate, final_ack):
                    continue
                if not _sequence_ack_matches(candidate, final_ack):
                    continue
                return syn, candidate, final_ack

    return first_partial


def _find_ack_for_packet(
    packets: list[PacketInfo],
    target: PacketInfo,
) -> PacketInfo | None:
    for candidate in packets:
        if candidate.packet_number <= target.packet_number:
            continue
        if not _is_ack_without_syn(candidate):
            continue
        if not _reverse_direction(target, candidate):
            continue
        if _sequence_ack_matches(target, candidate, consumes_fin=True):
            return candidate
    return None


def _termination_details(
    packets: list[PacketInfo],
) -> dict:
    reset_packets = [packet for packet in packets if _has_flag(packet, TCP_RST)]
    if reset_packets:
        return {
            "status": "reset",
            "packets": reset_packets,
            "fin_packets": [],
            "ack_packets": [],
            "complete": True,
        }

    fin_packets = [packet for packet in packets if _has_flag(packet, TCP_FIN)]
    if not fin_packets:
        return {
            "status": "not_observed",
            "packets": [],
            "fin_packets": [],
            "ack_packets": [],
            "complete": False,
        }

    directions = {
        (
            packet.source_ip,
            packet.source_port,
            packet.destination_ip,
            packet.destination_port,
        )
        for packet in fin_packets
    }
    bidirectional_fin = any(
        (
            destination_ip,
            destination_port,
            source_ip,
            source_port,
        )
        in directions
        for source_ip, source_port, destination_ip, destination_port in directions
    )
    acknowledgements = [
        acknowledgement
        for packet in fin_packets
        if (acknowledgement := _find_ack_for_packet(packets, packet))
        is not None
    ]
    complete = bidirectional_fin and len(acknowledgements) >= 2

    return {
        "status": "fin_complete" if complete else "fin_observed",
        "packets": fin_packets + acknowledgements,
        "fin_packets": fin_packets,
        "ack_packets": acknowledgements,
        "complete": complete,
    }


def _flag_counts(packets: list[PacketInfo]) -> dict[str, int]:
    return {
        "syn": sum(1 for packet in packets if _is_syn(packet)),
        "syn_ack": sum(1 for packet in packets if _is_syn_ack(packet)),
        "ack": sum(1 for packet in packets if _has_flag(packet, TCP_ACK)),
        "fin": sum(1 for packet in packets if _has_flag(packet, TCP_FIN)),
        "rst": sum(1 for packet in packets if _has_flag(packet, TCP_RST)),
        "psh": sum(1 for packet in packets if _has_flag(packet, TCP_PSH)),
    }


def _tcp_session_state(
    handshake_status: str,
    termination_status: str,
    payload_packet_count: int,
) -> str:
    if termination_status == "reset":
        return (
            "established_reset"
            if handshake_status == "complete"
            else "reset_observed"
        )
    if termination_status == "fin_complete":
        return (
            "established_closed"
            if handshake_status == "complete"
            else "closure_observed"
        )
    if termination_status == "fin_observed":
        return (
            "established_closure_incomplete"
            if handshake_status == "complete"
            else "partial_closure_observed"
        )
    if handshake_status == "complete":
        return "established_no_termination_observed"
    if handshake_status == "partial":
        return "partial_handshake"
    if payload_packet_count:
        return "midstream_payload_observed"
    return "midstream_control_observed"


def _tcp_session_summary(
    source_ip: str,
    source_port: int | None,
    destination_ip: str,
    destination_port: int | None,
    directionality: str,
    packet_count: int,
    handshake_status: str,
    termination_status: str,
    payload_packet_count: int,
    payload_bytes: int,
) -> str:
    source = _endpoint(source_ip, source_port)
    destination = _endpoint(destination_ip, destination_port)
    arrow = _flow_arrow(directionality)

    if handshake_status == "complete":
        opening = "A complete TCP three-way handshake was reconstructed"
    elif handshake_status == "partial":
        opening = "Only part of the TCP opening handshake was observed"
    else:
        opening = "The TCP flow was observed without its complete opening handshake"

    termination = {
        "reset": "A reset terminated or rejected the connection.",
        "fin_complete": (
            "FIN packets and their acknowledgements were observed in both "
            "directions."
        ),
        "fin_observed": (
            "FIN-based closure activity was observed, but the complete close "
            "sequence was not captured."
        ),
        "not_observed": "No TCP termination was observed in this capture.",
    }[termination_status]

    return (
        f"{opening} for {source} {arrow} {destination}. "
        f"The session segment contains {packet_count} TCP packets, "
        f"including {payload_packet_count} payload-carrying packets and "
        f"{payload_bytes} captured TCP payload bytes. {termination}"
    )


def _tcp_session_event(
    conversation: Conversation,
    packets: list[PacketInfo],
    *,
    session_index: int,
    session_count: int,
) -> ReconstructedEvent:
    ordered = sorted(
        packets,
        key=lambda packet: (packet.packet_number, packet.timestamp),
    )
    syn, syn_ack, final_ack = _find_handshake(ordered)
    handshake_packets = [
        packet for packet in (syn, syn_ack, final_ack) if packet is not None
    ]
    handshake_status = (
        "complete"
        if len(handshake_packets) == 3
        else "partial"
        if handshake_packets
        else "not_observed"
    )
    termination = _termination_details(ordered)
    payload_packets = [
        packet for packet in ordered if packet.tcp_payload_bytes > 0
    ]
    payload_bytes = sum(packet.tcp_payload_bytes for packet in payload_packets)
    anchor = syn or ordered[0]
    directionality = _segment_directionality(ordered)

    forward_payload_packets = [
        packet
        for packet in payload_packets
        if _same_direction(
            packet,
            anchor.source_ip,
            anchor.source_port,
            anchor.destination_ip,
            anchor.destination_port,
        )
    ]
    reverse_payload_packets = [
        packet for packet in payload_packets if packet not in forward_payload_packets
    ]
    evidence = _evidence(ordered, payload_packets=payload_packets)
    session_state = _tcp_session_state(
        handshake_status,
        termination["status"],
        len(payload_packets),
    )

    return ReconstructedEvent(
        event_id=_stable_event_id(
            "tcp_session_observed",
            conversation,
            evidence.packet_numbers,
        ),
        event_type="tcp_session_observed",
        category="transport",
        status="matched" if handshake_status == "complete" else "incomplete",
        confidence="confirmed",
        classification_scope="flow",
        start_time=ordered[0].timestamp,
        end_time=ordered[-1].timestamp,
        source_ip=anchor.source_ip,
        destination_ip=anchor.destination_ip,
        source_port=anchor.source_port,
        destination_port=anchor.destination_port,
        protocol="TCP",
        directionality=directionality,
        title="TCP session reconstructed",
        summary=_tcp_session_summary(
            anchor.source_ip,
            anchor.source_port,
            anchor.destination_ip,
            anchor.destination_port,
            directionality,
            len(ordered),
            handshake_status,
            termination["status"],
            len(payload_packets),
            payload_bytes,
        ),
        evidence=evidence,
        attributes={
            "flow_classification": conversation.protocol,
            "session_index": session_index,
            "session_count_for_flow": session_count,
            "first_observed_direction": (
                f"{_endpoint(anchor.source_ip, anchor.source_port)} → "
                f"{_endpoint(anchor.destination_ip, anchor.destination_port)}"
            ),
            "session_state": session_state,
            "handshake_status": handshake_status,
            "handshake_packet_numbers": _ordered_unique(
                packet.packet_number for packet in handshake_packets
            ),
            "syn_packet_number": syn.packet_number if syn else None,
            "syn_ack_packet_number": (
                syn_ack.packet_number if syn_ack else None
            ),
            "final_ack_packet_number": (
                final_ack.packet_number if final_ack else None
            ),
            "initiator": (
                _endpoint(syn.source_ip, syn.source_port) if syn else None
            ),
            "responder": (
                _endpoint(syn.destination_ip, syn.destination_port)
                if syn
                else None
            ),
            "termination_status": termination["status"],
            "termination_packet_numbers": _ordered_unique(
                packet.packet_number for packet in termination["packets"]
            ),
            "fin_packet_numbers": _ordered_unique(
                packet.packet_number for packet in termination["fin_packets"]
            ),
            "reset_packet_numbers": _ordered_unique(
                packet.packet_number
                for packet in ordered
                if _has_flag(packet, TCP_RST)
            ),
            "packet_count": len(ordered),
            "captured_tcp_payload_packet_count": len(payload_packets),
            "captured_tcp_payload_bytes": payload_bytes,
            "forward_payload_packet_count": len(forward_payload_packets),
            "forward_payload_bytes": sum(
                packet.tcp_payload_bytes for packet in forward_payload_packets
            ),
            "reverse_payload_packet_count": len(reverse_payload_packets),
            "reverse_payload_bytes": sum(
                packet.tcp_payload_bytes for packet in reverse_payload_packets
            ),
            "flag_counts": _flag_counts(ordered),
        },
    )


def _tcp_handshake_event(
    conversation: Conversation,
    syn: PacketInfo,
    syn_ack: PacketInfo,
    final_ack: PacketInfo,
) -> ReconstructedEvent:
    packets = [syn, syn_ack, final_ack]
    evidence = _evidence(packets)
    initiator = _endpoint(syn.source_ip, syn.source_port)
    responder = _endpoint(syn.destination_ip, syn.destination_port)

    return ReconstructedEvent(
        event_id=_stable_event_id(
            "tcp_connection_established",
            conversation,
            evidence.packet_numbers,
        ),
        event_type="tcp_connection_established",
        category="transport",
        status="matched",
        confidence="confirmed",
        classification_scope="transaction",
        start_time=syn.timestamp,
        end_time=final_ack.timestamp,
        source_ip=syn.source_ip,
        destination_ip=syn.destination_ip,
        source_port=syn.source_port,
        destination_port=syn.destination_port,
        protocol="TCP",
        directionality="bidirectional",
        title="TCP connection established",
        summary=(
            f"Reconstructed a TCP three-way handshake from {initiator} to "
            f"{responder} using packets {syn.packet_number}, "
            f"{syn_ack.packet_number}, and {final_ack.packet_number}."
        ),
        evidence=evidence,
        attributes={
            "initiator": initiator,
            "responder": responder,
            "syn_packet_number": syn.packet_number,
            "syn_ack_packet_number": syn_ack.packet_number,
            "final_ack_packet_number": final_ack.packet_number,
            "handshake_duration": round(final_ack.timestamp - syn.timestamp, 6),
        },
    )


def _tcp_termination_event(
    conversation: Conversation,
    packets: list[PacketInfo],
    termination: dict,
) -> ReconstructedEvent | None:
    evidence_packets = sorted(
        termination["packets"],
        key=lambda packet: (packet.packet_number, packet.timestamp),
    )
    if not evidence_packets:
        return None

    evidence = _evidence(evidence_packets)
    anchor = packets[0]
    directionality = _segment_directionality(packets)
    source = _endpoint(anchor.source_ip, anchor.source_port)
    destination = _endpoint(anchor.destination_ip, anchor.destination_port)
    arrow = _flow_arrow(directionality)

    if termination["status"] == "reset":
        event_type = "tcp_connection_reset"
        title = "TCP reset observed"
        status = "matched"
        summary = (
            f"Observed {len(termination['packets'])} TCP reset packet(s) in "
            f"the flow {source} {arrow} {destination}. A reset can terminate "
            "an established connection or reject an attempted connection; "
            "the capture alone does not determine the cause."
        )
    elif termination["complete"]:
        event_type = "tcp_connection_closed"
        title = "TCP FIN close reconstructed"
        status = "matched"
        summary = (
            f"Observed FIN packets and matching acknowledgements in both "
            f"directions for {source} {arrow} {destination}."
        )
    else:
        event_type = "tcp_connection_closure_observed"
        title = "Partial TCP FIN closure observed"
        status = "incomplete"
        summary = (
            f"Observed FIN-based closure activity for {source} {arrow} "
            f"{destination}, but the complete close sequence was not captured."
        )

    return ReconstructedEvent(
        event_id=_stable_event_id(
            event_type,
            conversation,
            evidence.packet_numbers,
        ),
        event_type=event_type,
        category="transport",
        status=status,
        confidence="confirmed",
        classification_scope="transaction",
        start_time=evidence_packets[0].timestamp,
        end_time=evidence_packets[-1].timestamp,
        source_ip=anchor.source_ip,
        destination_ip=anchor.destination_ip,
        source_port=anchor.source_port,
        destination_port=anchor.destination_port,
        protocol="TCP",
        directionality=directionality,
        title=title,
        summary=summary,
        evidence=evidence,
        attributes={
            "flow_classification": conversation.protocol,
            "termination_status": termination["status"],
            "fin_packet_numbers": _ordered_unique(
                packet.packet_number for packet in termination["fin_packets"]
            ),
            "ack_packet_numbers": _ordered_unique(
                packet.packet_number for packet in termination["ack_packets"]
            ),
            "reset_packet_numbers": _ordered_unique(
                packet.packet_number
                for packet in packets
                if _has_flag(packet, TCP_RST)
            ),
        },
    )


def _tcp_events(
    conversation: Conversation,
    packets: list[PacketInfo],
) -> list[ReconstructedEvent]:
    segments = _split_tcp_sessions(packets)
    events: list[ReconstructedEvent] = []

    for session_index, segment in enumerate(segments, start=1):
        events.append(
            _tcp_session_event(
                conversation,
                segment,
                session_index=session_index,
                session_count=len(segments),
            )
        )
        syn, syn_ack, final_ack = _find_handshake(segment)
        if syn is not None and syn_ack is not None and final_ack is not None:
            events.append(
                _tcp_handshake_event(
                    conversation,
                    syn,
                    syn_ack,
                    final_ack,
                )
            )

        termination = _termination_details(segment)
        termination_event = _tcp_termination_event(
            conversation,
            segment,
            termination,
        )
        if termination_event is not None:
            events.append(termination_event)

    return events



_DNS_TYPE_NAMES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    41: "OPT",
    64: "SVCB",
    65: "HTTPS",
    255: "ANY",
}
_DNS_RESPONSE_NAMES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}
_ICMP_ECHO_REQUEST_TYPES = {"ICMP": 8, "ICMPv6": 128}
_ICMP_ECHO_REPLY_TYPES = {"ICMP": 0, "ICMPv6": 129}


def _stable_packet_event_id(
    event_type: str,
    packets: list[PacketInfo],
) -> str:
    ordered = sorted(
        packets,
        key=lambda packet: (packet.packet_number, packet.timestamp),
    )
    first = ordered[0]
    identity = "|".join(
        [
            event_type,
            first.source_ip,
            str(first.source_port),
            first.destination_ip,
            str(first.destination_port),
            first.transport_protocol,
            ",".join(str(packet.packet_number) for packet in ordered),
        ]
    )
    digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:16]
    return f"{event_type.replace('_', '-')}-{digest}"


def _dns_name(packet: PacketInfo) -> str | None:
    if packet.dns_question_name is None:
        return None
    return packet.dns_question_name.rstrip(".").lower() or "."


def _dns_question_label(packet: PacketInfo) -> str:
    question_type = _DNS_TYPE_NAMES.get(
        packet.dns_question_type,
        str(packet.dns_question_type)
        if packet.dns_question_type is not None
        else "unknown type",
    )
    question_name = packet.dns_question_name or "an unspecified name"
    return f"{question_type} {question_name}"


def _dns_pending_key(packet: PacketInfo) -> tuple:
    return (
        packet.dns_transaction_id,
        packet.transport_protocol,
        packet.source_ip,
        packet.source_port,
        packet.destination_ip,
        packet.destination_port,
        _dns_name(packet),
        packet.dns_question_type,
        packet.dns_question_class,
    )


def _dns_response_key(packet: PacketInfo) -> tuple:
    return (
        packet.dns_transaction_id,
        packet.transport_protocol,
        packet.destination_ip,
        packet.destination_port,
        packet.source_ip,
        packet.source_port,
        _dns_name(packet),
        packet.dns_question_type,
        packet.dns_question_class,
    )


def _dns_compatible(query: PacketInfo, response: PacketInfo) -> bool:
    if query.dns_transaction_id != response.dns_transaction_id:
        return False
    if query.transport_protocol != response.transport_protocol:
        return False
    if not _reverse_direction(query, response):
        return False

    query_name = _dns_name(query)
    response_name = _dns_name(response)
    if query_name and response_name and query_name != response_name:
        return False
    if (
        query.dns_question_type is not None
        and response.dns_question_type is not None
        and query.dns_question_type != response.dns_question_type
    ):
        return False
    return True


def _dns_matched_event(
    queries: list[PacketInfo],
    response: PacketInfo,
) -> ReconstructedEvent:
    packets = sorted(
        [*queries, response],
        key=lambda packet: (packet.packet_number, packet.timestamp),
    )
    query = queries[0]
    evidence = _evidence(packets, payload_packets=packets)
    elapsed_ms = round((response.timestamp - query.timestamp) * 1000, 3)
    response_name = _DNS_RESPONSE_NAMES.get(
        response.dns_response_code,
        str(response.dns_response_code)
        if response.dns_response_code is not None
        else "unknown",
    )
    query_packets = [packet.packet_number for packet in queries]
    attempts = "query" if len(queries) == 1 else "query attempts"

    return ReconstructedEvent(
        event_id=_stable_packet_event_id("dns_transaction_matched", packets),
        event_type="dns_transaction_matched",
        category="name-resolution",
        status="matched",
        confidence="confirmed",
        classification_scope="transaction",
        start_time=query.timestamp,
        end_time=response.timestamp,
        source_ip=query.source_ip,
        destination_ip=query.destination_ip,
        source_port=query.source_port,
        destination_port=query.destination_port,
        protocol="DNS",
        directionality="bidirectional",
        title="DNS response matched",
        summary=(
            f"Matched DNS response packet {response.packet_number} to "
            f"{len(queries)} {attempts} for {_dns_question_label(query)}. "
            f"The response code was {response_name} with "
            f"{response.dns_answer_count or 0} answer record(s), observed "
            f"after {elapsed_ms} ms."
        ),
        evidence=evidence,
        attributes={
            "transaction_id": query.dns_transaction_id,
            "transport_protocol": query.transport_protocol,
            "query_name": query.dns_question_name,
            "query_type": query.dns_question_type,
            "query_type_name": _DNS_TYPE_NAMES.get(query.dns_question_type),
            "query_class": query.dns_question_class,
            "query_packet_numbers": query_packets,
            "response_packet_number": response.packet_number,
            "response_code": response.dns_response_code,
            "response_code_name": response_name,
            "answer_count": response.dns_answer_count or 0,
            "authority_count": response.dns_authority_count or 0,
            "additional_count": response.dns_additional_count or 0,
            "response_time_ms": elapsed_ms,
            "query_attempt_count": len(queries),
        },
    )


def _dns_unanswered_event(
    queries: list[PacketInfo],
) -> ReconstructedEvent:
    ordered = sorted(
        queries,
        key=lambda packet: (packet.packet_number, packet.timestamp),
    )
    query = ordered[0]
    evidence = _evidence(ordered, payload_packets=ordered)
    attempts = "attempt" if len(ordered) == 1 else "attempts"

    return ReconstructedEvent(
        event_id=_stable_packet_event_id("dns_query_unanswered", ordered),
        event_type="dns_query_unanswered",
        category="name-resolution",
        status="unmatched",
        confidence="confirmed",
        classification_scope="transaction",
        start_time=ordered[0].timestamp,
        end_time=ordered[-1].timestamp,
        source_ip=query.source_ip,
        destination_ip=query.destination_ip,
        source_port=query.source_port,
        destination_port=query.destination_port,
        protocol="DNS",
        directionality="unidirectional",
        title="DNS query unanswered in capture",
        summary=(
            f"Observed {len(ordered)} DNS query {attempts} for "
            f"{_dns_question_label(query)}, but no matching response was "
            "present in the analyzed capture."
        ),
        evidence=evidence,
        attributes={
            "transaction_id": query.dns_transaction_id,
            "transport_protocol": query.transport_protocol,
            "query_name": query.dns_question_name,
            "query_type": query.dns_question_type,
            "query_type_name": _DNS_TYPE_NAMES.get(query.dns_question_type),
            "query_class": query.dns_question_class,
            "query_packet_numbers": evidence.packet_numbers,
            "query_attempt_count": len(ordered),
        },
    )


def _dns_orphan_response_event(response: PacketInfo) -> ReconstructedEvent:
    evidence = _evidence([response], payload_packets=[response])
    response_name = _DNS_RESPONSE_NAMES.get(
        response.dns_response_code,
        str(response.dns_response_code)
        if response.dns_response_code is not None
        else "unknown",
    )

    return ReconstructedEvent(
        event_id=_stable_packet_event_id(
            "dns_response_without_query",
            [response],
        ),
        event_type="dns_response_without_query",
        category="name-resolution",
        status="unmatched",
        confidence="confirmed",
        classification_scope="transaction",
        start_time=response.timestamp,
        end_time=response.timestamp,
        source_ip=response.source_ip,
        destination_ip=response.destination_ip,
        source_port=response.source_port,
        destination_port=response.destination_port,
        protocol="DNS",
        directionality="unidirectional",
        title="DNS response without observed query",
        summary=(
            f"Observed DNS response packet {response.packet_number} for "
            f"{_dns_question_label(response)} with response code "
            f"{response_name}, but the matching query was not present in "
            "the analyzed capture."
        ),
        evidence=evidence,
        attributes={
            "transaction_id": response.dns_transaction_id,
            "transport_protocol": response.transport_protocol,
            "query_name": response.dns_question_name,
            "query_type": response.dns_question_type,
            "query_type_name": _DNS_TYPE_NAMES.get(
                response.dns_question_type
            ),
            "query_class": response.dns_question_class,
            "response_packet_number": response.packet_number,
            "response_code": response.dns_response_code,
            "response_code_name": response_name,
            "answer_count": response.dns_answer_count or 0,
            "authority_count": response.dns_authority_count or 0,
            "additional_count": response.dns_additional_count or 0,
        },
    )


def _dns_events(packets: list[PacketInfo]) -> list[ReconstructedEvent]:
    dns_packets = sorted(
        [
            packet
            for packet in packets
            if packet.dns_transaction_id is not None
            and packet.dns_is_response is not None
        ],
        key=lambda packet: (packet.packet_number, packet.timestamp),
    )
    pending: dict[tuple, list[list[PacketInfo]]] = defaultdict(list)
    events: list[ReconstructedEvent] = []

    for packet in dns_packets:
        if packet.dns_is_response is False:
            key = _dns_pending_key(packet)
            queues = pending[key]
            if (
                queues
                and packet.timestamp - queues[-1][-1].timestamp <= 5.0
            ):
                queues[-1].append(packet)
            else:
                queues.append([packet])
            continue

        response_key = _dns_response_key(packet)
        matched_queries: list[PacketInfo] | None = None
        queues = pending.get(response_key)
        if queues:
            matched_queries = queues.pop(0)
            if not queues:
                pending.pop(response_key, None)
        else:
            for key, candidate_queues in list(pending.items()):
                if not candidate_queues:
                    continue
                candidate = candidate_queues[0][0]
                if not _dns_compatible(candidate, packet):
                    continue
                matched_queries = candidate_queues.pop(0)
                if not candidate_queues:
                    pending.pop(key, None)
                break

        if matched_queries is None:
            events.append(_dns_orphan_response_event(packet))
        else:
            events.append(_dns_matched_event(matched_queries, packet))

    for queues in pending.values():
        for queries in queues:
            events.append(_dns_unanswered_event(queries))

    return events


def _icmp_echo_kind(packet: PacketInfo) -> str | None:
    if packet.icmp_identifier is None or packet.icmp_sequence is None:
        return None
    if packet.icmp_type == _ICMP_ECHO_REQUEST_TYPES.get(
        packet.transport_protocol
    ):
        return "request"
    if packet.icmp_type == _ICMP_ECHO_REPLY_TYPES.get(packet.transport_protocol):
        return "reply"
    return None


def _icmp_key(packet: PacketInfo) -> tuple:
    return (
        packet.transport_protocol,
        packet.source_ip,
        packet.destination_ip,
        packet.icmp_identifier,
        packet.icmp_sequence,
    )


def _icmp_reply_key(packet: PacketInfo) -> tuple:
    return (
        packet.transport_protocol,
        packet.destination_ip,
        packet.source_ip,
        packet.icmp_identifier,
        packet.icmp_sequence,
    )


def _icmp_matched_event(
    requests: list[PacketInfo],
    reply: PacketInfo,
) -> ReconstructedEvent:
    packets = sorted(
        [*requests, reply],
        key=lambda packet: (packet.packet_number, packet.timestamp),
    )
    request = requests[0]
    evidence = _evidence(packets)
    elapsed_ms = round((reply.timestamp - request.timestamp) * 1000, 3)
    protocol_name = "ICMPv6" if request.transport_protocol == "ICMPv6" else "ICMP"

    return ReconstructedEvent(
        event_id=_stable_packet_event_id("icmp_echo_matched", packets),
        event_type="icmp_echo_matched",
        category="control",
        status="matched",
        confidence="confirmed",
        classification_scope="transaction",
        start_time=request.timestamp,
        end_time=reply.timestamp,
        source_ip=request.source_ip,
        destination_ip=request.destination_ip,
        protocol=protocol_name,
        directionality="bidirectional",
        title=f"{protocol_name} echo reply matched",
        summary=(
            f"Matched echo reply packet {reply.packet_number} to "
            f"{len(requests)} request packet(s) with identifier "
            f"{request.icmp_identifier} and sequence "
            f"{request.icmp_sequence}. The reply was observed after "
            f"{elapsed_ms} ms."
        ),
        evidence=evidence,
        attributes={
            "identifier": request.icmp_identifier,
            "sequence": request.icmp_sequence,
            "request_packet_numbers": [
                packet.packet_number for packet in requests
            ],
            "reply_packet_number": reply.packet_number,
            "response_time_ms": elapsed_ms,
            "request_attempt_count": len(requests),
            "network_layer": request.network_layer,
        },
    )


def _icmp_unanswered_event(
    requests: list[PacketInfo],
) -> ReconstructedEvent:
    ordered = sorted(
        requests,
        key=lambda packet: (packet.packet_number, packet.timestamp),
    )
    request = ordered[0]
    evidence = _evidence(ordered)
    protocol_name = "ICMPv6" if request.transport_protocol == "ICMPv6" else "ICMP"

    return ReconstructedEvent(
        event_id=_stable_packet_event_id(
            "icmp_echo_request_unanswered",
            ordered,
        ),
        event_type="icmp_echo_request_unanswered",
        category="control",
        status="unmatched",
        confidence="confirmed",
        classification_scope="transaction",
        start_time=ordered[0].timestamp,
        end_time=ordered[-1].timestamp,
        source_ip=request.source_ip,
        destination_ip=request.destination_ip,
        protocol=protocol_name,
        directionality="unidirectional",
        title=f"{protocol_name} echo request unanswered in capture",
        summary=(
            f"Observed {len(ordered)} echo request packet(s) with "
            f"identifier {request.icmp_identifier} and sequence "
            f"{request.icmp_sequence}, but no matching reply was present "
            "in the analyzed capture."
        ),
        evidence=evidence,
        attributes={
            "identifier": request.icmp_identifier,
            "sequence": request.icmp_sequence,
            "request_packet_numbers": evidence.packet_numbers,
            "request_attempt_count": len(ordered),
            "network_layer": request.network_layer,
        },
    )


def _icmp_orphan_reply_event(reply: PacketInfo) -> ReconstructedEvent:
    evidence = _evidence([reply])
    protocol_name = "ICMPv6" if reply.transport_protocol == "ICMPv6" else "ICMP"

    return ReconstructedEvent(
        event_id=_stable_packet_event_id(
            "icmp_echo_reply_without_request",
            [reply],
        ),
        event_type="icmp_echo_reply_without_request",
        category="control",
        status="unmatched",
        confidence="confirmed",
        classification_scope="transaction",
        start_time=reply.timestamp,
        end_time=reply.timestamp,
        source_ip=reply.source_ip,
        destination_ip=reply.destination_ip,
        protocol=protocol_name,
        directionality="unidirectional",
        title=f"{protocol_name} echo reply without observed request",
        summary=(
            f"Observed echo reply packet {reply.packet_number} with "
            f"identifier {reply.icmp_identifier} and sequence "
            f"{reply.icmp_sequence}, but the matching request was not "
            "present in the analyzed capture."
        ),
        evidence=evidence,
        attributes={
            "identifier": reply.icmp_identifier,
            "sequence": reply.icmp_sequence,
            "reply_packet_number": reply.packet_number,
            "network_layer": reply.network_layer,
        },
    )


def _icmp_events(packets: list[PacketInfo]) -> list[ReconstructedEvent]:
    echo_packets = sorted(
        [packet for packet in packets if _icmp_echo_kind(packet) is not None],
        key=lambda packet: (packet.packet_number, packet.timestamp),
    )
    pending: dict[tuple, list[list[PacketInfo]]] = defaultdict(list)
    events: list[ReconstructedEvent] = []

    for packet in echo_packets:
        if _icmp_echo_kind(packet) == "request":
            key = _icmp_key(packet)
            queues = pending[key]
            if (
                queues
                and packet.timestamp - queues[-1][-1].timestamp <= 5.0
            ):
                queues[-1].append(packet)
            else:
                queues.append([packet])
            continue

        key = _icmp_reply_key(packet)
        queues = pending.get(key)
        if not queues:
            events.append(_icmp_orphan_reply_event(packet))
            continue

        requests = queues.pop(0)
        if not queues:
            pending.pop(key, None)
        events.append(_icmp_matched_event(requests, packet))

    for queues in pending.values():
        for requests in queues:
            events.append(_icmp_unanswered_event(requests))

    return events


_FRAGMENT_SET_TIMEOUT_SECONDS = 30.0
_IP_PROTOCOL_NAMES = {
    1: "ICMP",
    2: "IGMP",
    6: "TCP",
    17: "UDP",
    41: "IPv6",
    47: "GRE",
    50: "ESP",
    51: "AH",
    89: "OSPF",
}


def _fragment_key(packet: PacketInfo) -> tuple[str, str, int, int | None]:
    assert packet.fragment_id is not None
    return (
        packet.source_ip,
        packet.destination_ip,
        packet.fragment_id,
        packet.ip_protocol_number,
    )


def _fragment_payload_length(packet: PacketInfo) -> int:
    if packet.ip_payload_bytes is not None:
        return max(packet.ip_payload_bytes, 0)
    if packet.captured_ip_payload_bytes is not None:
        return max(packet.captured_ip_payload_bytes, 0)
    return 0


def _fragment_signature(packet: PacketInfo) -> tuple[int, int, str | None]:
    return (
        packet.fragment_offset,
        _fragment_payload_length(packet),
        packet.fragment_payload_sha256,
    )


def _split_fragment_sets(
    packets: list[PacketInfo],
) -> list[list[PacketInfo]]:
    """Split reused IPv4 identification values into capture-visible sets.

    IPv4 identification values may be reused. A new offset-zero fragment after
    a set already contains both an initial and terminal fragment starts a new
    set, unless it is an immediate exact retransmission. A long idle gap also
    starts a new set. Out-of-order terminal fragments remain grouped with a
    later initial fragment because the existing set does not yet contain both
    boundaries.
    """

    ordered = sorted(
        packets,
        key=lambda packet: (packet.timestamp, packet.packet_number),
    )
    groups: list[list[PacketInfo]] = []
    current: list[PacketInfo] = []

    for packet in ordered:
        if not current:
            current = [packet]
            continue

        idle = packet.timestamp - current[-1].timestamp
        has_first = any(item.fragment_offset == 0 for item in current)
        has_final = any(not item.more_fragments for item in current)
        exact_duplicate = any(
            _fragment_signature(item) == _fragment_signature(packet)
            for item in current
        )
        immediate_duplicate = exact_duplicate and idle <= 5.0
        starts_reused_id_set = (
            packet.fragment_offset == 0
            and has_first
            and has_final
            and not immediate_duplicate
        )

        if idle > _FRAGMENT_SET_TIMEOUT_SECONDS or starts_reused_id_set:
            groups.append(current)
            current = [packet]
        else:
            current.append(packet)

    if current:
        groups.append(current)

    return groups


def _merge_fragment_ranges(
    records: list[dict],
    *,
    final_end: int | None,
) -> tuple[list[dict], list[dict], int]:
    """Return gaps, overlaps and covered bytes for fragment ranges."""

    unique_ranges = sorted(
        {(record["start"], record["end"]) for record in records},
        key=lambda item: (item[0], item[1]),
    )
    gaps: list[dict] = []
    overlaps: list[dict] = []
    cursor = 0
    covered_bytes = 0

    for start, end in unique_ranges:
        if end <= start:
            continue

        if start > cursor and final_end is not None and cursor < final_end:
            gap_end = min(start, final_end)
            if gap_end > cursor:
                gaps.append(
                    {
                        "start": cursor,
                        "end": gap_end,
                        "length": gap_end - cursor,
                    }
                )

        if start < cursor:
            overlap_end = min(cursor, end)
            if overlap_end > start:
                overlaps.append(
                    {
                        "start": start,
                        "end": overlap_end,
                        "length": overlap_end - start,
                    }
                )

        new_start = max(start, cursor)
        bounded_end = min(end, final_end) if final_end is not None else end
        if bounded_end > new_start:
            covered_bytes += bounded_end - new_start
        cursor = max(cursor, end)

    if final_end is not None and cursor < final_end:
        gaps.append(
            {
                "start": cursor,
                "end": final_end,
                "length": final_end - cursor,
            }
        )

    return gaps, overlaps, covered_bytes


def _fragment_protocol(packet: PacketInfo) -> str:
    if packet.protocol != "IPv4 fragment":
        return packet.protocol
    return _IP_PROTOCOL_NAMES.get(
        packet.ip_protocol_number,
        f"IP protocol {packet.ip_protocol_number}"
        if packet.ip_protocol_number is not None
        else "IPv4",
    )


def _fragment_set_event(packets: list[PacketInfo]) -> ReconstructedEvent:
    ordered_by_packet = sorted(
        packets,
        key=lambda packet: (packet.packet_number, packet.timestamp),
    )
    ordered_by_arrival = sorted(
        packets,
        key=lambda packet: (packet.timestamp, packet.packet_number),
    )
    anchor = next(
        (packet for packet in packets if packet.fragment_offset == 0),
        ordered_by_arrival[0],
    )
    records: list[dict] = []

    for packet in ordered_by_arrival:
        payload_length = _fragment_payload_length(packet)
        start = packet.fragment_offset
        end = start + payload_length
        if start == 0:
            role = "initial"
        elif packet.more_fragments:
            role = "middle"
        else:
            role = "terminal"

        records.append(
            {
                "packet_number": packet.packet_number,
                "offset": start,
                "start": start,
                "end": end,
                "payload_bytes": payload_length,
                "captured_payload_bytes": packet.captured_ip_payload_bytes,
                "more_fragments": packet.more_fragments,
                "dont_fragment": packet.dont_fragment,
                "truncated": packet.ip_payload_truncated,
                "role": role,
                "payload_sha256": packet.fragment_payload_sha256,
            }
        )

    has_first = any(record["start"] == 0 for record in records)
    terminal_records = [
        record for record in records if not record["more_fragments"]
    ]
    has_final = bool(terminal_records)
    final_end = (
        max(record["end"] for record in terminal_records)
        if terminal_records
        else None
    )
    gaps, range_overlaps, covered_bytes = _merge_fragment_ranges(
        records,
        final_end=final_end,
    )

    signatures: Counter[tuple[int, int, str | None]] = Counter(
        (
            record["start"],
            record["end"],
            record["payload_sha256"],
        )
        for record in records
    )
    duplicate_count = sum(count - 1 for count in signatures.values())
    hashes_by_range: dict[tuple[int, int], set[str | None]] = defaultdict(set)
    for record in records:
        hashes_by_range[(record["start"], record["end"])].add(
            record["payload_sha256"]
        )
    conflicting_duplicate_ranges = [
        {"start": start, "end": end, "length": end - start}
        for (start, end), hashes in sorted(hashes_by_range.items())
        if len(hashes) > 1
    ]

    unique_range_count = len(
        {(record["start"], record["end"]) for record in records}
    )
    non_duplicate_overlap = bool(range_overlaps)
    truncated = any(record["truncated"] for record in records)
    malformed_nonfinal = any(
        record["more_fragments"]
        and record["payload_bytes"] % 8 != 0
        for record in records
    )
    arrival_offsets = [record["offset"] for record in records]
    out_of_order = arrival_offsets != sorted(arrival_offsets)

    if conflicting_duplicate_ranges or non_duplicate_overlap:
        reassembly_status = "ambiguous_overlap"
        event_type = "ipv4_fragment_overlap_observed"
        title = "IPv4 fragment overlap observed"
        status = "incomplete"
    elif not has_first:
        reassembly_status = "incomplete_missing_initial_fragment"
        event_type = "ipv4_fragment_set_incomplete"
        title = "Incomplete IPv4 fragment set"
        status = "incomplete"
    elif not has_final:
        reassembly_status = "incomplete_missing_terminal_fragment"
        event_type = "ipv4_fragment_set_incomplete"
        title = "Incomplete IPv4 fragment set"
        status = "incomplete"
    elif gaps:
        reassembly_status = "incomplete_gap"
        event_type = "ipv4_fragment_set_incomplete"
        title = "IPv4 fragment gap observed"
        status = "incomplete"
    elif truncated:
        reassembly_status = "incomplete_truncated_capture"
        event_type = "ipv4_fragment_set_incomplete"
        title = "Truncated IPv4 fragment set"
        status = "incomplete"
    elif malformed_nonfinal:
        reassembly_status = "invalid_nonfinal_length"
        event_type = "ipv4_fragment_set_incomplete"
        title = "Invalid IPv4 fragment length"
        status = "incomplete"
    elif duplicate_count:
        reassembly_status = "complete_with_duplicates"
        event_type = "ipv4_fragment_set_reconstructed"
        title = "IPv4 fragment set reconstructed"
        status = "matched"
    else:
        reassembly_status = "complete"
        event_type = "ipv4_fragment_set_reconstructed"
        title = "IPv4 fragment set reconstructed"
        status = "matched"

    evidence = _evidence(ordered_by_packet, payload_packets=ordered_by_packet)
    protocol = _fragment_protocol(anchor)
    fragment_word = "fragment" if len(records) == 1 else "fragments"
    expected_text = (
        f" covering {final_end} IPv4 payload bytes"
        if final_end is not None
        else " with no terminal fragment captured"
    )

    if status == "matched":
        summary = (
            f"Identified a complete captured fragment set for IPv4 datagram "
            f"ID {anchor.fragment_id} from {anchor.source_ip} to "
            f"{anchor.destination_ip} using {len(records)} captured "
            f"{fragment_word}{expected_text}."
        )
        if duplicate_count:
            summary += f" {duplicate_count} duplicate fragment packet(s) were observed."
    else:
        reasons: list[str] = []
        if not has_first:
            reasons.append("the initial fragment was not captured")
        if not has_final:
            reasons.append("the terminal fragment was not captured")
        if gaps:
            reasons.append(f"{len(gaps)} payload gap(s) remain")
        if range_overlaps or conflicting_duplicate_ranges:
            reasons.append("overlapping fragment ranges were observed")
        if truncated:
            reasons.append("one or more fragments were capture-truncated")
        if malformed_nonfinal:
            reasons.append("a non-terminal fragment length was not divisible by 8")
        reason_text = "; ".join(reasons) or "the set was incomplete"
        summary = (
            f"Observed an incomplete IPv4 fragment set for datagram ID "
            f"{anchor.fragment_id} from {anchor.source_ip} to "
            f"{anchor.destination_ip}: {reason_text}."
        )

    return ReconstructedEvent(
        event_id=_stable_packet_event_id(event_type, ordered_by_packet),
        event_type=event_type,
        category="fragmentation",
        status=status,
        confidence="confirmed",
        classification_scope="transaction",
        start_time=ordered_by_arrival[0].timestamp,
        end_time=ordered_by_arrival[-1].timestamp,
        source_ip=anchor.source_ip,
        destination_ip=anchor.destination_ip,
        source_port=anchor.source_port,
        destination_port=anchor.destination_port,
        protocol=protocol,
        directionality="unidirectional",
        title=title,
        summary=summary,
        evidence=evidence,
        attributes={
            "fragment_id": anchor.fragment_id,
            "ip_protocol_number": anchor.ip_protocol_number,
            "encapsulated_protocol": protocol,
            "fragment_count": len(records),
            "unique_fragment_range_count": unique_range_count,
            "duplicate_fragment_count": duplicate_count,
            "has_initial_fragment": has_first,
            "has_terminal_fragment": has_final,
            "expected_payload_bytes": final_end,
            "covered_payload_bytes": covered_bytes,
            "fragment_set_complete": status == "matched",
            "payload_reassembled": False,
            "reassembly_status": reassembly_status,
            "out_of_order": out_of_order,
            "capture_truncated": truncated,
            "invalid_nonfinal_length": malformed_nonfinal,
            "gaps": gaps,
            "overlaps": range_overlaps,
            "conflicting_duplicate_ranges": conflicting_duplicate_ranges,
            "fragments": records,
        },
    )


def _fragmentation_events(
    packets: list[PacketInfo],
) -> list[ReconstructedEvent]:
    grouped: dict[tuple[str, str, int, int | None], list[PacketInfo]] = (
        defaultdict(list)
    )
    for packet in packets:
        if packet.network_layer != "IPv4" or packet.fragment_id is None:
            continue
        grouped[_fragment_key(packet)].append(packet)

    events: list[ReconstructedEvent] = []
    for key in sorted(grouped):
        for fragment_set in _split_fragment_sets(grouped[key]):
            events.append(_fragment_set_event(fragment_set))
    return events


def reconstruct_events(
    packets: list[PacketInfo],
    conversations: list[Conversation],
) -> ReconstructionResult:
    """Build evidence-backed flow and transport reconstruction events.

    E2.8 retains flow, TCP, DNS, ICMP, IPv4-fragment, SIP, HTTP,
    and CMP reconstruction while reporting flow-level and higher-level
    evidence coverage separately.
    """

    packets_by_flow: dict[tuple, list[PacketInfo]] = defaultdict(list)
    for packet in packets:
        packets_by_flow[conversation_key_for_packet(packet)].append(packet)

    events: list[ReconstructedEvent] = []
    linked_packet_numbers: set[int] = set()

    for conversation in conversations:
        key = conversation_key(
            conversation.source_ip,
            conversation.source_port,
            conversation.destination_ip,
            conversation.destination_port,
            conversation.protocol,
        )
        supporting_packets = packets_by_flow.get(key, [])

        if not supporting_packets:
            continue

        flow_event = _flow_event(conversation, supporting_packets)
        events.append(flow_event)
        linked_packet_numbers.update(flow_event.evidence.packet_numbers)

        if all(
            packet.transport_protocol == "TCP"
            for packet in supporting_packets
        ):
            tcp_events = _tcp_events(conversation, supporting_packets)
            events.extend(tcp_events)
            for event in tcp_events:
                linked_packet_numbers.update(event.evidence.packet_numbers)

            http_events: list[ReconstructedEvent] = []
            for session_index, session_packets in enumerate(
                _split_tcp_sessions(supporting_packets),
                start=1,
            ):
                http_events.extend(
                    reconstruct_http_events(
                        conversation,
                        session_packets,
                        session_index=session_index,
                    )
                )
            events.extend(http_events)
            for event in http_events:
                linked_packet_numbers.update(event.evidence.packet_numbers)

    correlated_events = [
        *_dns_events(packets),
        *_icmp_events(packets),
        *_fragmentation_events(packets),
        *reconstruct_sip_events(packets),
    ]
    events.extend(correlated_events)
    for event in correlated_events:
        linked_packet_numbers.update(event.evidence.packet_numbers)

    events.sort(
        key=lambda event: (
            event.start_time,
            event.evidence.first_packet_number,
            event.event_type,
            event.event_id,
        )
    )

    all_packet_numbers = {packet.packet_number for packet in packets}
    unlinked_packet_numbers = sorted(
        all_packet_numbers - linked_packet_numbers
    )
    analyzed_packets = len(all_packet_numbers)
    coverage = (
        round(len(linked_packet_numbers) / analyzed_packets * 100, 2)
        if analyzed_packets
        else 0.0
    )

    event_type_counts = dict(
        sorted(Counter(event.event_type for event in events).items())
    )
    flow_event_count = event_type_counts.get("flow_observed", 0)
    higher_level_events = [
        event for event in events if event.event_type != "flow_observed"
    ]
    higher_level_linked_packet_numbers = {
        packet_number
        for event in higher_level_events
        for packet_number in event.evidence.packet_numbers
    }
    higher_level_coverage = (
        round(
            len(higher_level_linked_packet_numbers)
            / analyzed_packets
            * 100,
            2,
        )
        if analyzed_packets
        else 0.0
    )

    return ReconstructionResult(
        summary=ReconstructionSummary(
            engine_version=ENGINE_VERSION,
            event_count=len(events),
            flow_event_count=flow_event_count,
            higher_level_event_count=len(higher_level_events),
            analyzed_packets=analyzed_packets,
            linked_packets=len(linked_packet_numbers),
            evidence_coverage_percent=coverage,
            higher_level_linked_packets=len(
                higher_level_linked_packet_numbers
            ),
            higher_level_evidence_coverage_percent=higher_level_coverage,
            event_type_counts=event_type_counts,
            unlinked_packet_numbers=unlinked_packet_numbers,
        ),
        events=events,
    )
