from dataclasses import dataclass
from pathlib import Path
import struct
import time
from typing import Literal

from scapy.config import conf

# PacketLens currently analyzes IPv4 endpoints only. Disabling Scapy's IPv6
# layer loading keeps unsupported IPv6 frames from being partially interpreted.
conf.ipv6_enabled = False

from scapy.error import Scapy_Exception
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.utils import PcapReader

from backend.app.config import MAX_CAPTURE_FRAMES, MAX_PARSE_SECONDS
from backend.app.models.packet_info import PacketInfo
from backend.app.utils.protocol_identifier import identify_protocol

LimitReason = Literal["frame_limit", "time_limit"]


@dataclass(frozen=True)
class CaptureParseResult:
    packets: list[PacketInfo]
    frames_processed: int
    is_partial: bool
    limit_reason: LimitReason | None


class CaptureReadError(Exception):
    """Raised when Scapy cannot read a capture file safely."""


class EmptyCaptureError(Exception):
    """Raised when a capture contains no analyzable IPv4 packets."""


def _packet_to_info(packet, packet_number: int) -> PacketInfo | None:
    # This release intentionally analyzes IPv4 only. Unsupported frames such
    # as ARP and IPv6 are skipped instead of creating blank endpoints.
    if IP not in packet:
        return None

    source_ip = packet[IP].src
    destination_ip = packet[IP].dst

    source_port = None
    destination_port = None
    protocol = "IP"

    if TCP in packet:
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport
        protocol = identify_protocol(
            source_port,
            destination_port,
            "TCP",
        )
    elif UDP in packet:
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport
        protocol = identify_protocol(
            source_port,
            destination_port,
            "UDP",
        )
    elif ICMP in packet:
        protocol = "ICMP"

    return PacketInfo(
        packet_number=packet_number,
        timestamp=float(packet.time),
        source_ip=source_ip,
        destination_ip=destination_ip,
        protocol=protocol,
        source_port=source_port,
        destination_port=destination_port,
        length=len(packet),
    )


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

    packets: list[PacketInfo] = []
    frames_processed = 0
    is_partial = False
    limit_reason: LimitReason | None = None
    deadline = time.monotonic() + max_seconds
    reader = None
    capture_file = None

    try:
        capture_file = path.open("rb")
        reader = PcapReader(capture_file)

        for frame_number, packet in enumerate(reader, start=1):
            if frame_number > max_frames:
                is_partial = True
                limit_reason = "frame_limit"
                break

            if time.monotonic() >= deadline:
                is_partial = True
                limit_reason = "time_limit"
                break

            frames_processed += 1
            packet_info = _packet_to_info(packet, frame_number)

            if packet_info is not None:
                packets.append(packet_info)
    except (
        Scapy_Exception,
        EOFError,
        OSError,
        ValueError,
        struct.error,
    ) as exc:
        raise CaptureReadError(
            "Capture file is corrupted or unreadable."
        ) from exc
    finally:
        if reader is not None:
            reader.close()

        if capture_file is not None and not capture_file.closed:
            capture_file.close()

    if frames_processed == 0 and not is_partial:
        raise EmptyCaptureError("Capture contains no packets.")

    if not packets and not is_partial:
        raise EmptyCaptureError(
            "Capture contains no supported IPv4 packets."
        )

    return CaptureParseResult(
        packets=packets,
        frames_processed=frames_processed,
        is_partial=is_partial,
        limit_reason=limit_reason,
    )


def parse_pcap(file_path: str) -> list[PacketInfo]:
    """Compatibility wrapper returning only supported IPv4 packets."""
    return parse_capture(file_path).packets
