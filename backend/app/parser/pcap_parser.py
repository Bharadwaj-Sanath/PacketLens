from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import hashlib
import ipaddress
from pathlib import Path
import re
import struct
import time
from typing import Literal

from scapy.error import Scapy_Exception
from scapy.utils import RawPcapNgReader, RawPcapReader

from backend.app.config import MAX_CAPTURE_FRAMES, MAX_PARSE_SECONDS
from backend.app.models.packet_info import PacketInfo
from backend.app.utils.protocol_identifier import identify_protocol

LimitReason = Literal["frame_limit", "time_limit"]

PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"

LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_USB_LINUX = 189
LINKTYPE_USB_LINUX_MMAPPED = 220
LINKTYPE_IPV4 = 228
LINKTYPE_IPV6 = 229
LINKTYPE_LINUX_SLL2 = 276

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_ARP = 0x0806
ETHERTYPE_VLAN = {0x8100, 0x88A8, 0x9100}
ETHERTYPE_IPV6 = 0x86DD
ETHERTYPE_PPPOE_SESSION = 0x8864

IP_PROTOCOL_ICMP = 1
IP_PROTOCOL_TCP = 6
IP_PROTOCOL_UDP = 17
IP_PROTOCOL_IPV6_FRAGMENT = 44
IP_PROTOCOL_ICMPV6 = 58

_SIP_REQUEST_LINE_RE = re.compile(
    r"^([A-Z]+)\s+(\S+)\s+SIP/2\.0$",
    re.IGNORECASE,
)
_SIP_RESPONSE_LINE_RE = re.compile(
    r"^SIP/2\.0\s+(\d{3})(?:\s+(.*))?$",
    re.IGNORECASE,
)
_SIP_CSEQ_RE = re.compile(r"^(\d+)\s+([A-Z]+)$", re.IGNORECASE)
_SIP_VIA_BRANCH_RE = re.compile(
    r"(?:^|;)\s*branch=([^;,\s]+)",
    re.IGNORECASE,
)
_SIP_DTMF_SIGNAL_RE = re.compile(
    r"^\s*signal\s*=\s*([^\s]+)\s*$",
    re.IGNORECASE | re.MULTILINE,
)
_SIP_DTMF_DURATION_RE = re.compile(
    r"^\s*duration\s*=\s*(\d+)\s*$",
    re.IGNORECASE | re.MULTILINE,
)
_SIP_MAX_HEADER_BYTES = 65_536

_HTTP_REQUEST_LINE_RE = re.compile(
    r"^([A-Z]+)\s+(\S+)\s+(HTTP/\d(?:\.\d)?)$",
    re.IGNORECASE,
)
_HTTP_RESPONSE_LINE_RE = re.compile(
    r"^(HTTP/\d(?:\.\d)?)\s+(\d{3})(?:\s+(.*))?$",
    re.IGNORECASE,
)
_HTTP_MAX_HEADER_BYTES = 65_536


@dataclass(frozen=True)
class CaptureParseResult:
    packets: list[PacketInfo]
    frames_processed: int
    is_partial: bool
    limit_reason: LimitReason | None
    frame_breakdown: dict[str, int]
    unsupported_by_link_type: dict[str, int]
    total_wire_bytes: int
    first_timestamp: float | None
    last_timestamp: float | None
    parse_ms: float

    @property
    def capture_duration(self) -> float:
        if self.first_timestamp is None or self.last_timestamp is None:
            return 0.0
        return max(0.0, self.last_timestamp - self.first_timestamp)

    @property
    def unsupported_frames(self) -> int:
        return sum(self.unsupported_by_link_type.values())


@dataclass(frozen=True)
class _DecodedFrame:
    packet: PacketInfo | None
    category: str
    unsupported_label: str | None = None


@dataclass(frozen=True)
class _FragmentContext:
    source_port: int | None
    destination_port: int | None
    transport_protocol: str
    protocol: str
    payload_protocol: str | None


class CaptureReadError(Exception):
    """Raised when the capture container cannot be read safely."""


class EmptyCaptureError(Exception):
    """Raised when a capture contains no frames."""


def _timestamp_from_metadata(metadata, *, nanosecond_pcap: bool) -> float:
    if hasattr(metadata, "sec"):
        divisor = 1_000_000_000 if nanosecond_pcap else 1_000_000
        return float(metadata.sec) + (float(metadata.usec) / divisor)

    ticks = (int(metadata.tshigh) << 32) | int(metadata.tslow)
    return ticks / float(metadata.tsresol)


def _wire_length(metadata, data: bytes) -> int:
    return int(getattr(metadata, "wirelen", len(data)) or len(data))


def _linktype_label(linktype: int) -> str:
    return {
        LINKTYPE_NULL: "Loopback link-layer",
        LINKTYPE_ETHERNET: "Ethernet",
        LINKTYPE_RAW: "Raw IP",
        LINKTYPE_LINUX_SLL: "Linux cooked capture",
        LINKTYPE_USB_LINUX: "USB Linux",
        LINKTYPE_USB_LINUX_MMAPPED: "USB Linux",
        LINKTYPE_IPV4: "Raw IPv4",
        LINKTYPE_IPV6: "Raw IPv6",
        LINKTYPE_LINUX_SLL2: "Linux cooked capture v2",
    }.get(linktype, f"Link type {linktype}")


def _network_payload(data: bytes, linktype: int) -> tuple[int | None, int]:
    """Return ``(EtherType, payload offset)`` for common capture link types."""
    if linktype == LINKTYPE_ETHERNET:
        if len(data) < 14:
            return None, 0

        ether_type = struct.unpack("!H", data[12:14])[0]
        offset = 14

        while ether_type in ETHERTYPE_VLAN:
            if len(data) < offset + 4:
                return None, 0
            ether_type = struct.unpack("!H", data[offset + 2 : offset + 4])[0]
            offset += 4

        if ether_type == ETHERTYPE_PPPOE_SESSION:
            if len(data) < offset + 8:
                return None, 0
            ppp_protocol = struct.unpack("!H", data[offset + 6 : offset + 8])[0]
            offset += 8
            ether_type = {
                0x0021: ETHERTYPE_IPV4,
                0x0057: ETHERTYPE_IPV6,
            }.get(ppp_protocol)

        return ether_type, offset

    if linktype == LINKTYPE_LINUX_SLL:
        if len(data) < 16:
            return None, 0
        return struct.unpack("!H", data[14:16])[0], 16

    if linktype == LINKTYPE_LINUX_SLL2:
        if len(data) < 20:
            return None, 0
        return struct.unpack("!H", data[0:2])[0], 20

    if linktype in {LINKTYPE_RAW, LINKTYPE_IPV4, LINKTYPE_IPV6}:
        if not data:
            return None, 0
        version = data[0] >> 4
        if version == 4:
            return ETHERTYPE_IPV4, 0
        if version == 6:
            return ETHERTYPE_IPV6, 0
        return None, 0

    if linktype == LINKTYPE_NULL:
        if len(data) < 4:
            return None, 0
        family_le = int.from_bytes(data[:4], "little")
        family_be = int.from_bytes(data[:4], "big")
        families = {family_le, family_be}
        if 2 in families:
            return ETHERTYPE_IPV4, 4
        if families & {24, 28, 30}:
            return ETHERTYPE_IPV6, 4

    return None, 0


def _transport_details(
    payload: bytes,
    protocol_number: int,
) -> tuple[
    int | None,
    int | None,
    str,
    bytes,
    int | None,
    int | None,
    int | None,
    int | None,
    int | None,
    int,
    int | None,
    int | None,
]:
    if protocol_number == IP_PROTOCOL_TCP and len(payload) >= 20:
        source_port, destination_port = struct.unpack("!HH", payload[:4])
        sequence = struct.unpack("!I", payload[4:8])[0]
        acknowledgement = struct.unpack("!I", payload[8:12])[0]
        data_offset = (payload[12] >> 4) * 4
        if data_offset < 20 or data_offset > len(payload):
            data_offset = 20
        application_payload = payload[data_offset:]
        return (
            source_port,
            destination_port,
            "TCP",
            application_payload,
            payload[13],
            sequence,
            acknowledgement,
            struct.unpack("!H", payload[14:16])[0],
            len(application_payload),
            None,
            None,
        )

    if protocol_number == IP_PROTOCOL_UDP and len(payload) >= 8:
        source_port, destination_port = struct.unpack("!HH", payload[:4])
        return (
            source_port,
            destination_port,
            "UDP",
            payload[8:],
            None,
            None,
            None,
            None,
            0,
            None,
            None,
        )

    if protocol_number == IP_PROTOCOL_ICMP and len(payload) >= 2:
        return (
            None,
            None,
            "ICMP",
            payload[4:],
            None,
            None,
            None,
            None,
            0,
            payload[0],
            payload[1],
        )

    if protocol_number == IP_PROTOCOL_ICMPV6 and len(payload) >= 2:
        return (
            None,
            None,
            "ICMPv6",
            payload[4:],
            None,
            None,
            None,
            None,
            0,
            payload[0],
            payload[1],
        )

    return (
        None,
        None,
        "IP",
        b"",
        None,
        None,
        None,
        None,
        0,
        None,
        None,
    )



def _decode_dns_name(
    message: bytes,
    offset: int,
) -> tuple[str | None, int | None]:
    """Decode one DNS name while protecting against pointer loops."""
    labels: list[str] = []
    cursor = offset
    next_offset: int | None = None
    visited: set[int] = set()

    while True:
        if cursor >= len(message) or cursor in visited:
            return None, None
        visited.add(cursor)

        length = message[cursor]
        if length == 0:
            if next_offset is None:
                next_offset = cursor + 1
            break

        if length & 0xC0 == 0xC0:
            if cursor + 1 >= len(message):
                return None, None
            pointer = ((length & 0x3F) << 8) | message[cursor + 1]
            if pointer >= len(message):
                return None, None
            if next_offset is None:
                next_offset = cursor + 2
            cursor = pointer
            continue

        if length & 0xC0 or length > 63:
            return None, None

        label_start = cursor + 1
        label_end = label_start + length
        if label_end > len(message):
            return None, None

        labels.append(
            message[label_start:label_end].decode(
                "utf-8",
                errors="replace",
            )
        )
        cursor = label_end

        if len(labels) > 127:
            return None, None

    return ".".join(labels) or ".", next_offset


def _dns_metadata(
    payload: bytes,
    transport_protocol: str,
    source_port: int | None,
    destination_port: int | None,
) -> dict[str, int | str | bool | None]:
    """Extract safe DNS header and first-question metadata when available."""
    if 53 not in {source_port, destination_port}:
        return {}

    message = payload
    if transport_protocol == "TCP":
        if len(message) < 14:
            return {}
        declared_length = int.from_bytes(message[:2], "big")
        if declared_length < 12 or len(message) - 2 < declared_length:
            return {}
        message = message[2 : 2 + declared_length]

    if len(message) < 12:
        return {}

    flags = int.from_bytes(message[2:4], "big")
    opcode = (flags >> 11) & 0x0F
    if opcode > 6:
        return {}

    question_count = int.from_bytes(message[4:6], "big")
    answer_count = int.from_bytes(message[6:8], "big")
    authority_count = int.from_bytes(message[8:10], "big")
    additional_count = int.from_bytes(message[10:12], "big")

    if (
        question_count
        + answer_count
        + authority_count
        + additional_count
        == 0
    ):
        return {}

    question_name: str | None = None
    question_type: int | None = None
    question_class: int | None = None

    if question_count:
        question_name, question_end = _decode_dns_name(message, 12)
        if question_end is None or question_end + 4 > len(message):
            return {}
        question_type = int.from_bytes(
            message[question_end : question_end + 2],
            "big",
        )
        question_class = int.from_bytes(
            message[question_end + 2 : question_end + 4],
            "big",
        )

    return {
        "dns_transaction_id": int.from_bytes(message[:2], "big"),
        "dns_is_response": bool(flags & 0x8000),
        "dns_opcode": opcode,
        "dns_response_code": flags & 0x0F,
        "dns_question_name": question_name,
        "dns_question_type": question_type,
        "dns_question_class": question_class,
        "dns_answer_count": answer_count,
        "dns_authority_count": authority_count,
        "dns_additional_count": additional_count,
    }



def _http_metadata(
    payload: bytes,
    transport_protocol: str,
) -> dict[str, int | str | bool | None]:
    """Extract one packet-contained HTTP start line and header block.

    Body continuation across later TCP segments is reconstructed separately.
    This parser never treats a port number alone as HTTP evidence.
    """
    if transport_protocol != "TCP" or not payload:
        return {}

    sample = payload[:_HTTP_MAX_HEADER_BYTES]
    header_end = sample.find(b"\r\n\r\n")
    separator_length = 4
    if header_end < 0:
        header_end = sample.find(b"\n\n")
        separator_length = 2

    header_complete = header_end >= 0
    if header_complete:
        header_bytes = sample[:header_end]
        consumed_header_bytes = header_end + separator_length
    else:
        header_bytes = sample
        consumed_header_bytes = len(sample)

    header_text = header_bytes.decode("latin-1", errors="replace")
    raw_lines = header_text.replace("\r\n", "\n").split("\n")
    if not raw_lines:
        return {}

    first_line = raw_lines[0].strip()
    response_match = _HTTP_RESPONSE_LINE_RE.match(first_line)
    request_match = _HTTP_REQUEST_LINE_RE.match(first_line)
    if response_match is None and request_match is None:
        return {}

    unfolded: list[str] = []
    for line in raw_lines[1:]:
        if line[:1] in {" ", "\t"} and unfolded:
            unfolded[-1] = f"{unfolded[-1]} {line.strip()}"
        else:
            unfolded.append(line)

    headers: dict[str, list[str]] = {}
    for line in unfolded:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        normalized = name.strip().lower()
        if normalized:
            headers.setdefault(normalized, []).append(value.strip())

    def header(name: str) -> str | None:
        values = headers.get(name)
        return values[0] if values else None

    content_length: int | None = None
    content_length_value = header("content-length")
    if content_length_value is not None:
        try:
            parsed_length = int(content_length_value.strip())
        except ValueError:
            parsed_length = -1
        if parsed_length >= 0:
            content_length = parsed_length

    if response_match is not None:
        is_response = True
        method = None
        request_target = None
        version = response_match.group(1).upper()
        status_code = int(response_match.group(2))
        reason_phrase = (response_match.group(3) or "").strip() or None
    else:
        assert request_match is not None
        is_response = False
        method = request_match.group(1).upper()
        request_target = request_match.group(2)
        version = request_match.group(3).upper()
        status_code = None
        reason_phrase = None

    body_bytes = (
        max(0, len(payload) - consumed_header_bytes)
        if header_complete
        else 0
    )

    return {
        "http_is_response": is_response,
        "http_method": method,
        "http_request_target": request_target,
        "http_version": version,
        "http_status_code": status_code,
        "http_reason_phrase": reason_phrase,
        "http_host": header("host"),
        "http_content_type": header("content-type"),
        "http_content_length": content_length,
        "http_transfer_encoding": header("transfer-encoding"),
        "http_connection": header("connection"),
        "http_user_agent": header("user-agent"),
        "http_server": header("server"),
        "http_header_bytes": consumed_header_bytes,
        "http_body_bytes_in_packet": body_bytes,
        "http_header_complete": header_complete,
    }


def _sip_metadata(payload: bytes) -> dict[str, int | str | bool | None]:
    """Extract bounded SIP message metadata from one captured payload.

    The parser records only fields that are present in a complete SIP start
    line and header block carried by this packet. It does not reassemble SIP
    over TCP or claim that a complete dialog exists from one message alone.
    """
    if not payload:
        return {}

    sample = payload[:_SIP_MAX_HEADER_BYTES]
    header_end = sample.find(b"\r\n\r\n")
    separator_length = 4
    if header_end < 0:
        header_end = sample.find(b"\n\n")
        separator_length = 2

    if header_end < 0:
        header_bytes = sample
        body_bytes = b""
    else:
        header_bytes = sample[:header_end]
        body_bytes = sample[header_end + separator_length :]

    header_text = header_bytes.decode("latin-1", errors="replace")
    raw_lines = header_text.replace("\r\n", "\n").split("\n")
    if not raw_lines:
        return {}

    first_line = raw_lines[0].strip()
    response_match = _SIP_RESPONSE_LINE_RE.match(first_line)
    request_match = _SIP_REQUEST_LINE_RE.match(first_line)
    if response_match is None and request_match is None:
        return {}

    unfolded: list[str] = []
    for line in raw_lines[1:]:
        if line[:1] in {" ", "\t"} and unfolded:
            unfolded[-1] = f"{unfolded[-1]} {line.strip()}"
        else:
            unfolded.append(line)

    headers: dict[str, list[str]] = {}
    for line in unfolded:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        normalized = name.strip().lower()
        if not normalized:
            continue
        headers.setdefault(normalized, []).append(value.strip())

    compact_aliases = {
        "call-id": ("call-id", "i"),
        "from": ("from", "f"),
        "to": ("to", "t"),
        "via": ("via", "v"),
        "content-type": ("content-type", "c"),
        "content-length": ("content-length", "l"),
    }

    def header(name: str) -> str | None:
        for candidate in compact_aliases.get(name, (name,)):
            values = headers.get(candidate)
            if values:
                return values[0]
        return None

    cseq_number: int | None = None
    cseq_method: str | None = None
    cseq_value = header("cseq")
    if cseq_value:
        cseq_match = _SIP_CSEQ_RE.match(cseq_value.strip())
        if cseq_match:
            cseq_number = int(cseq_match.group(1))
            cseq_method = cseq_match.group(2).upper()

    content_length: int | None = None
    content_length_value = header("content-length")
    if content_length_value:
        try:
            parsed_length = int(content_length_value.strip())
        except ValueError:
            parsed_length = -1
        if parsed_length >= 0:
            content_length = parsed_length
            body_bytes = body_bytes[:parsed_length]

    via_branch: str | None = None
    via_value = header("via")
    if via_value:
        branch_match = _SIP_VIA_BRANCH_RE.search(via_value)
        if branch_match:
            via_branch = branch_match.group(1)

    content_type = header("content-type")
    dtmf_signal: str | None = None
    dtmf_duration: int | None = None
    if content_type and content_type.split(";", 1)[0].strip().lower() in {
        "application/dtmf-relay",
        "application/dtmf",
    }:
        body_text = body_bytes.decode("latin-1", errors="replace")
        signal_match = _SIP_DTMF_SIGNAL_RE.search(body_text)
        duration_match = _SIP_DTMF_DURATION_RE.search(body_text)
        if signal_match:
            dtmf_signal = signal_match.group(1)
        if duration_match:
            dtmf_duration = int(duration_match.group(1))

    if response_match is not None:
        is_response = True
        method = None
        request_uri = None
        status_code = int(response_match.group(1))
        reason_phrase = (response_match.group(2) or "").strip() or None
    else:
        assert request_match is not None
        is_response = False
        method = request_match.group(1).upper()
        request_uri = request_match.group(2)
        status_code = None
        reason_phrase = None

    return {
        "sip_is_response": is_response,
        "sip_method": method,
        "sip_status_code": status_code,
        "sip_reason_phrase": reason_phrase,
        "sip_request_uri": request_uri,
        "sip_call_id": header("call-id"),
        "sip_cseq_number": cseq_number,
        "sip_cseq_method": cseq_method,
        "sip_from": header("from"),
        "sip_to": header("to"),
        "sip_content_type": content_type,
        "sip_content_length": content_length,
        "sip_user_agent": header("user-agent"),
        "sip_server": header("server"),
        "sip_via_branch": via_branch,
        "sip_dtmf_signal": dtmf_signal,
        "sip_dtmf_duration_ms": dtmf_duration,
    }


def _icmp_echo_identity(
    transport_payload: bytes,
    transport_protocol: str,
    icmp_type: int | None,
) -> tuple[int | None, int | None]:
    echo_types = {
        "ICMP": {0, 8},
        "ICMPv6": {128, 129},
    }
    if (
        icmp_type not in echo_types.get(transport_protocol, set())
        or len(transport_payload) < 8
    ):
        return None, None

    return (
        int.from_bytes(transport_payload[4:6], "big"),
        int.from_bytes(transport_payload[6:8], "big"),
    )

def _parse_ipv4(
    data: bytes,
    offset: int,
    *,
    packet_number: int,
    timestamp: float,
    wire_length: int,
    fragment_cache: dict[tuple[str, str, int, int], _FragmentContext],
) -> PacketInfo | None:
    if len(data) < offset + 20:
        return None

    version_ihl = data[offset]
    if version_ihl >> 4 != 4:
        return None

    header_length = (version_ihl & 0x0F) * 4
    if header_length < 20 or len(data) < offset + header_length:
        return None

    total_length = struct.unpack("!H", data[offset + 2 : offset + 4])[0]
    packet_end = min(len(data), offset + total_length) if total_length else len(data)
    identification = struct.unpack("!H", data[offset + 4 : offset + 6])[0]
    flags_fragment = struct.unpack("!H", data[offset + 6 : offset + 8])[0]
    dont_fragment = bool(flags_fragment & 0x4000)
    more_fragments = bool(flags_fragment & 0x2000)
    fragment_offset = (flags_fragment & 0x1FFF) * 8
    protocol_number = data[offset + 9]
    source_ip = str(ipaddress.IPv4Address(data[offset + 12 : offset + 16]))
    destination_ip = str(ipaddress.IPv4Address(data[offset + 16 : offset + 20]))
    fragment_key = (source_ip, destination_ip, identification, protocol_number)
    transport_payload = data[offset + header_length : packet_end]
    declared_payload_bytes = (
        max(total_length - header_length, 0)
        if total_length
        else len(transport_payload)
    )
    captured_payload_bytes = len(transport_payload)
    payload_truncated = captured_payload_bytes < declared_payload_bytes
    is_fragment = more_fragments or fragment_offset > 0
    fragment_payload_sha256 = (
        hashlib.sha256(transport_payload).hexdigest()
        if is_fragment
        else None
    )

    if fragment_offset > 0:
        context = fragment_cache.get(fragment_key)
        if context is None:
            return PacketInfo(
                packet_number=packet_number,
                timestamp=timestamp,
                source_ip=source_ip,
                destination_ip=destination_ip,
                protocol="IPv4 fragment",
                network_layer="IPv4",
                transport_protocol="IP",
                ip_protocol_number=protocol_number,
                length=wire_length,
                fragment_id=identification,
                fragment_offset=fragment_offset,
                more_fragments=more_fragments,
                dont_fragment=dont_fragment,
                ip_header_bytes=header_length,
                ip_total_length=total_length or None,
                ip_payload_bytes=declared_payload_bytes,
                captured_ip_payload_bytes=captured_payload_bytes,
                ip_payload_truncated=payload_truncated,
                fragment_payload_sha256=fragment_payload_sha256,
            )

        return PacketInfo(
            packet_number=packet_number,
            timestamp=timestamp,
            source_ip=source_ip,
            destination_ip=destination_ip,
            protocol=context.protocol,
            network_layer="IPv4",
            transport_protocol=context.transport_protocol,
            payload_protocol=context.payload_protocol,
            ip_protocol_number=protocol_number,
            source_port=context.source_port,
            destination_port=context.destination_port,
            length=wire_length,
            fragment_id=identification,
            fragment_offset=fragment_offset,
            more_fragments=more_fragments,
            dont_fragment=dont_fragment,
            ip_header_bytes=header_length,
            ip_total_length=total_length or None,
            ip_payload_bytes=declared_payload_bytes,
            captured_ip_payload_bytes=captured_payload_bytes,
            ip_payload_truncated=payload_truncated,
            fragment_payload_sha256=fragment_payload_sha256,
        )

    (
        source_port,
        destination_port,
        transport_protocol,
        application_payload,
        tcp_flags,
        tcp_sequence,
        tcp_acknowledgement,
        tcp_window,
        tcp_payload_bytes,
        icmp_type,
        icmp_code,
    ) = _transport_details(transport_payload, protocol_number)

    if transport_protocol in {"TCP", "UDP"}:
        protocol, payload_protocol = identify_protocol(
            source_port,
            destination_port,
            transport_protocol,
            application_payload,
        )
    elif transport_protocol == "ICMP":
        protocol, payload_protocol = "ICMP", None
    else:
        protocol, payload_protocol = "IPv4", None

    dns_metadata = _dns_metadata(
        application_payload,
        transport_protocol,
        source_port,
        destination_port,
    )
    sip_metadata = _sip_metadata(application_payload)
    http_metadata = _http_metadata(
        application_payload,
        transport_protocol,
    )
    icmp_identifier, icmp_sequence = _icmp_echo_identity(
        transport_payload,
        transport_protocol,
        icmp_type,
    )

    if more_fragments:
        fragment_cache[fragment_key] = _FragmentContext(
            source_port=source_port,
            destination_port=destination_port,
            transport_protocol=transport_protocol,
            protocol=protocol,
            payload_protocol=payload_protocol,
        )

    return PacketInfo(
        packet_number=packet_number,
        timestamp=timestamp,
        source_ip=source_ip,
        destination_ip=destination_ip,
        protocol=protocol,
        network_layer="IPv4",
        transport_protocol=transport_protocol,
        payload_protocol=payload_protocol,
        ip_protocol_number=protocol_number,
        source_port=source_port,
        destination_port=destination_port,
        length=wire_length,
        tcp_flags=tcp_flags,
        tcp_sequence=tcp_sequence,
        tcp_acknowledgement=tcp_acknowledgement,
        tcp_window=tcp_window,
        tcp_payload_bytes=tcp_payload_bytes,
        icmp_type=icmp_type,
        icmp_code=icmp_code,
        icmp_identifier=icmp_identifier,
        icmp_sequence=icmp_sequence,
        **dns_metadata,
        **sip_metadata,
        **http_metadata,
        fragment_id=identification if (more_fragments or fragment_offset) else None,
        fragment_offset=fragment_offset,
        more_fragments=more_fragments,
        dont_fragment=dont_fragment,
        ip_header_bytes=header_length,
        ip_total_length=total_length or None,
        ip_payload_bytes=declared_payload_bytes,
        captured_ip_payload_bytes=captured_payload_bytes,
        ip_payload_truncated=payload_truncated,
        fragment_payload_sha256=fragment_payload_sha256,
    )


def _ipv6_transport_offset(data: bytes, offset: int) -> tuple[int, int, int | None, int]:
    next_header = data[offset + 6]
    cursor = offset + 40
    fragment_id: int | None = None
    fragment_offset = 0

    while next_header in {0, 43, 44, 60}:
        if next_header == IP_PROTOCOL_IPV6_FRAGMENT:
            if len(data) < cursor + 8:
                break
            next_header = data[cursor]
            fragment_bits = struct.unpack("!H", data[cursor + 2 : cursor + 4])[0]
            fragment_offset = ((fragment_bits >> 3) & 0x1FFF) * 8
            fragment_id = struct.unpack("!I", data[cursor + 4 : cursor + 8])[0]
            cursor += 8
            continue

        if len(data) < cursor + 2:
            break
        header_length = (data[cursor + 1] + 1) * 8
        next_header = data[cursor]
        cursor += header_length

    return next_header, cursor, fragment_id, fragment_offset


def _parse_ipv6(
    data: bytes,
    offset: int,
    *,
    packet_number: int,
    timestamp: float,
    wire_length: int,
) -> PacketInfo | None:
    if len(data) < offset + 40 or data[offset] >> 4 != 6:
        return None

    source_ip = str(ipaddress.IPv6Address(data[offset + 8 : offset + 24]))
    destination_ip = str(ipaddress.IPv6Address(data[offset + 24 : offset + 40]))
    next_header, transport_offset, fragment_id, fragment_offset = (
        _ipv6_transport_offset(data, offset)
    )
    payload_length = struct.unpack("!H", data[offset + 4 : offset + 6])[0]
    packet_end = min(len(data), offset + 40 + payload_length)
    transport_payload = data[transport_offset:packet_end]
    (
        source_port,
        destination_port,
        transport_protocol,
        application_payload,
        tcp_flags,
        tcp_sequence,
        tcp_acknowledgement,
        tcp_window,
        tcp_payload_bytes,
        icmp_type,
        icmp_code,
    ) = _transport_details(transport_payload, next_header)

    if transport_protocol in {"TCP", "UDP"}:
        protocol, payload_protocol = identify_protocol(
            source_port,
            destination_port,
            transport_protocol,
            application_payload,
        )
    elif transport_protocol == "ICMPv6":
        protocol, payload_protocol = "ICMPv6", None
    else:
        protocol, payload_protocol = "IPv6", None

    dns_metadata = _dns_metadata(
        application_payload,
        transport_protocol,
        source_port,
        destination_port,
    )
    sip_metadata = _sip_metadata(application_payload)
    http_metadata = _http_metadata(
        application_payload,
        transport_protocol,
    )
    icmp_identifier, icmp_sequence = _icmp_echo_identity(
        transport_payload,
        transport_protocol,
        icmp_type,
    )

    return PacketInfo(
        packet_number=packet_number,
        timestamp=timestamp,
        source_ip=source_ip,
        destination_ip=destination_ip,
        protocol=protocol,
        network_layer="IPv6",
        transport_protocol=transport_protocol,
        payload_protocol=payload_protocol,
        ip_protocol_number=next_header,
        source_port=source_port,
        destination_port=destination_port,
        length=wire_length,
        tcp_flags=tcp_flags,
        tcp_sequence=tcp_sequence,
        tcp_acknowledgement=tcp_acknowledgement,
        tcp_window=tcp_window,
        tcp_payload_bytes=tcp_payload_bytes,
        icmp_type=icmp_type,
        icmp_code=icmp_code,
        icmp_identifier=icmp_identifier,
        icmp_sequence=icmp_sequence,
        **dns_metadata,
        **sip_metadata,
        **http_metadata,
        fragment_id=fragment_id,
        fragment_offset=fragment_offset,
        more_fragments=False,
    )


def _parse_arp(
    data: bytes,
    offset: int,
    *,
    packet_number: int,
    timestamp: float,
    wire_length: int,
) -> PacketInfo | None:
    if len(data) < offset + 8:
        return None

    hardware_length = data[offset + 4]
    protocol_length = data[offset + 5]
    operation = struct.unpack("!H", data[offset + 6 : offset + 8])[0]
    address_offset = offset + 8
    target_protocol_offset = (
        address_offset
        + hardware_length
        + protocol_length
        + hardware_length
    )

    if protocol_length != 4 or len(data) < target_protocol_offset + 4:
        return None

    source_protocol_offset = address_offset + hardware_length
    source_ip = str(
        ipaddress.IPv4Address(
            data[source_protocol_offset : source_protocol_offset + 4]
        )
    )
    destination_ip = str(
        ipaddress.IPv4Address(
            data[target_protocol_offset : target_protocol_offset + 4]
        )
    )

    return PacketInfo(
        packet_number=packet_number,
        timestamp=timestamp,
        source_ip=source_ip,
        destination_ip=destination_ip,
        protocol="ARP",
        network_layer="ARP",
        transport_protocol="ARP",
        length=wire_length,
        arp_operation=operation,
    )


def _decode_frame(
    data: bytes,
    *,
    linktype: int,
    packet_number: int,
    timestamp: float,
    wire_length: int,
    fragment_cache: dict[tuple[str, str, int, int], _FragmentContext],
) -> _DecodedFrame:
    ether_type, offset = _network_payload(data, linktype)

    if ether_type == ETHERTYPE_IPV4:
        packet = _parse_ipv4(
            data,
            offset,
            packet_number=packet_number,
            timestamp=timestamp,
            wire_length=wire_length,
            fragment_cache=fragment_cache,
        )
        if packet is None:
            return _DecodedFrame(
                packet=None,
                category="Malformed IPv4",
                unsupported_label="Malformed IPv4",
            )
        return _DecodedFrame(packet=packet, category="IPv4")

    if ether_type == ETHERTYPE_IPV6:
        packet = _parse_ipv6(
            data,
            offset,
            packet_number=packet_number,
            timestamp=timestamp,
            wire_length=wire_length,
        )
        if packet is None:
            return _DecodedFrame(
                packet=None,
                category="Malformed IPv6",
                unsupported_label="Malformed IPv6",
            )
        return _DecodedFrame(packet=packet, category="IPv6")

    if ether_type == ETHERTYPE_ARP:
        packet = _parse_arp(
            data,
            offset,
            packet_number=packet_number,
            timestamp=timestamp,
            wire_length=wire_length,
        )
        if packet is None:
            return _DecodedFrame(
                packet=None,
                category="Unsupported ARP",
                unsupported_label="Unsupported ARP",
            )
        return _DecodedFrame(packet=packet, category="ARP")

    if ether_type is not None:
        label = f"EtherType 0x{ether_type:04x}"
    else:
        label = _linktype_label(linktype)
    return _DecodedFrame(
        packet=None,
        category=label,
        unsupported_label=label,
    )


def _flow_key(packet: PacketInfo) -> tuple:
    endpoints = sorted(
        [
            (packet.source_ip, packet.source_port or -1),
            (packet.destination_ip, packet.destination_port or -1),
        ]
    )
    return tuple(endpoints), packet.transport_protocol


def _label_confidence(packet: PacketInfo) -> int:
    if packet.payload_protocol:
        return 3
    if packet.protocol.endswith("-associated"):
        return 2
    return 1


def _apply_flow_labels(packets: list[PacketInfo]) -> None:
    best_labels: dict[tuple, tuple[int, str, str | None]] = {}

    for packet in packets:
        if packet.transport_protocol not in {"TCP", "UDP"}:
            continue
        key = _flow_key(packet)
        candidate = (
            _label_confidence(packet),
            packet.protocol,
            packet.payload_protocol,
        )
        current = best_labels.get(key)
        if current is None or candidate[0] > current[0]:
            best_labels[key] = candidate

    for packet in packets:
        key = _flow_key(packet)
        selected = best_labels.get(key)
        if selected is None:
            continue
        # Propagate the flow-level display label so every packet in the flow
        # groups consistently. Keep payload_protocol packet-specific: a TCP
        # SYN, ACK, or FIN does not become payload-confirmed merely because a
        # later packet in the same flow contains recognizable application data.
        packet.protocol = selected[1]


def _apply_fragment_labels(packets: list[PacketInfo]) -> None:
    """Associate out-of-order IPv4 fragments with their first fragment."""
    contexts: dict[tuple[str, str, int, int], _FragmentContext] = {}

    for packet in packets:
        if (
            packet.network_layer != "IPv4"
            or packet.fragment_id is None
            or packet.fragment_offset != 0
            or packet.ip_protocol_number is None
        ):
            continue

        contexts[
            (
                packet.source_ip,
                packet.destination_ip,
                packet.fragment_id,
                packet.ip_protocol_number,
            )
        ] = _FragmentContext(
            source_port=packet.source_port,
            destination_port=packet.destination_port,
            transport_protocol=packet.transport_protocol,
            protocol=packet.protocol,
            payload_protocol=packet.payload_protocol,
        )

    for packet in packets:
        if (
            packet.network_layer != "IPv4"
            or packet.fragment_id is None
            or packet.fragment_offset == 0
            or packet.ip_protocol_number is None
        ):
            continue

        context = contexts.get(
            (
                packet.source_ip,
                packet.destination_ip,
                packet.fragment_id,
                packet.ip_protocol_number,
            )
        )
        if context is None:
            continue

        packet.source_port = context.source_port
        packet.destination_port = context.destination_port
        packet.transport_protocol = context.transport_protocol
        packet.protocol = context.protocol
        packet.payload_protocol = context.payload_protocol


def parse_capture(
    file_path: str,
    *,
    max_frames: int = MAX_CAPTURE_FRAMES,
    max_seconds: float = MAX_PARSE_SECONDS,
) -> CaptureParseResult:
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"{file_path} does not exist.")

    if path.stat().st_size == 0:
        raise EmptyCaptureError("Capture file is empty.")

    if max_frames <= 0:
        raise ValueError("max_frames must be greater than zero.")

    if max_seconds <= 0:
        raise ValueError("max_seconds must be greater than zero.")

    start = time.perf_counter()
    deadline = time.monotonic() + max_seconds
    packets: list[PacketInfo] = []
    frame_breakdown: Counter[str] = Counter()
    unsupported_by_link_type: Counter[str] = Counter()
    fragment_cache: dict[tuple[str, str, int, int], _FragmentContext] = {}
    frames_processed = 0
    total_wire_bytes = 0
    first_timestamp: float | None = None
    last_timestamp: float | None = None
    is_partial = False
    limit_reason: LimitReason | None = None

    try:
        with path.open("rb") as capture_file:
            magic = capture_file.read(4)
            capture_file.seek(0)
            reader_class = (
                RawPcapNgReader if magic == PCAPNG_MAGIC else RawPcapReader
            )

            with reader_class(capture_file) as reader:
                default_linktype = int(getattr(reader, "linktype", -1) or -1)
                nanosecond_pcap = bool(getattr(reader, "nano", False))

                for frame_number, (raw_frame, metadata) in enumerate(
                    reader,
                    start=1,
                ):
                    if frame_number > max_frames:
                        is_partial = True
                        limit_reason = "frame_limit"
                        break

                    if time.monotonic() >= deadline:
                        is_partial = True
                        limit_reason = "time_limit"
                        break

                    frames_processed += 1
                    linktype = int(
                        getattr(metadata, "linktype", default_linktype)
                    )
                    timestamp = _timestamp_from_metadata(
                        metadata,
                        nanosecond_pcap=nanosecond_pcap,
                    )
                    wire_length = _wire_length(metadata, raw_frame)
                    total_wire_bytes += wire_length
                    first_timestamp = (
                        timestamp
                        if first_timestamp is None
                        else min(first_timestamp, timestamp)
                    )
                    last_timestamp = (
                        timestamp
                        if last_timestamp is None
                        else max(last_timestamp, timestamp)
                    )
                    decoded = _decode_frame(
                        raw_frame,
                        linktype=linktype,
                        packet_number=frame_number,
                        timestamp=timestamp,
                        wire_length=wire_length,
                        fragment_cache=fragment_cache,
                    )
                    frame_breakdown[decoded.category] += 1

                    if decoded.packet is not None:
                        packets.append(decoded.packet)
                    elif decoded.unsupported_label is not None:
                        unsupported_by_link_type[decoded.unsupported_label] += 1
    except (
        Scapy_Exception,
        EOFError,
        OSError,
        ValueError,
        struct.error,
    ) as exc:
        raise CaptureReadError(
            "Capture container is malformed, truncated, or unreadable."
        ) from exc

    if frames_processed == 0 and not is_partial:
        raise EmptyCaptureError("Capture contains no frames.")

    _apply_fragment_labels(packets)
    _apply_flow_labels(packets)

    return CaptureParseResult(
        packets=packets,
        frames_processed=frames_processed,
        is_partial=is_partial,
        limit_reason=limit_reason,
        frame_breakdown=dict(sorted(frame_breakdown.items())),
        unsupported_by_link_type=dict(sorted(unsupported_by_link_type.items())),
        total_wire_bytes=total_wire_bytes,
        first_timestamp=first_timestamp,
        last_timestamp=last_timestamp,
        parse_ms=round((time.perf_counter() - start) * 1000, 3),
    )


def parse_pcap(file_path: str) -> list[PacketInfo]:
    """Compatibility wrapper returning analyzed network packets."""
    return parse_capture(file_path).packets
