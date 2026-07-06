from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import ipaddress
from pathlib import Path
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
]:
    if protocol_number == IP_PROTOCOL_TCP and len(payload) >= 20:
        source_port, destination_port = struct.unpack("!HH", payload[:4])
        data_offset = (payload[12] >> 4) * 4
        if data_offset < 20 or data_offset > len(payload):
            data_offset = 20
        return (
            source_port,
            destination_port,
            "TCP",
            payload[data_offset:],
            payload[13],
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
        )

    if protocol_number == IP_PROTOCOL_ICMP and len(payload) >= 2:
        return (
            None,
            None,
            "ICMP",
            payload[4:],
            None,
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
            payload[0],
            payload[1],
        )

    return None, None, "IP", b"", None, None, None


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
    more_fragments = bool(flags_fragment & 0x2000)
    fragment_offset = (flags_fragment & 0x1FFF) * 8
    protocol_number = data[offset + 9]
    source_ip = str(ipaddress.IPv4Address(data[offset + 12 : offset + 16]))
    destination_ip = str(ipaddress.IPv4Address(data[offset + 16 : offset + 20]))
    fragment_key = (source_ip, destination_ip, identification, protocol_number)
    transport_payload = data[offset + header_length : packet_end]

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
        )

    (
        source_port,
        destination_port,
        transport_protocol,
        application_payload,
        tcp_flags,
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
        icmp_type=icmp_type,
        icmp_code=icmp_code,
        fragment_id=identification if (more_fragments or fragment_offset) else None,
        fragment_offset=fragment_offset,
        more_fragments=more_fragments,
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
        icmp_type=icmp_type,
        icmp_code=icmp_code,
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
