from pathlib import Path
import struct

from scapy.config import conf

# PacketLens currently analyzes IPv4 endpoints only. Disabling Scapy's IPv6
# layer loading keeps unsupported IPv6 frames from being partially interpreted.
conf.ipv6_enabled = False

from scapy.error import Scapy_Exception
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.utils import rdpcap

from backend.app.models.packet_info import PacketInfo
from backend.app.utils.protocol_identifier import identify_protocol



class CaptureReadError(Exception):
    """Raised when Scapy cannot read a capture file safely."""


class EmptyCaptureError(Exception):
    """Raised when a capture contains no analyzable IPv4 packets."""


def parse_pcap(file_path: str) -> list[PacketInfo]:
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"{file_path} does not exist.")

    if path.stat().st_size == 0:
        raise EmptyCaptureError("Capture file is empty.")

    try:
        with path.open("rb") as capture_file:
            raw_packets = rdpcap(capture_file)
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
    if not raw_packets:
        raise EmptyCaptureError("Capture contains no packets.")

    parsed_packets: list[PacketInfo] = []

    for index, packet in enumerate(raw_packets, start=1):
        # This release intentionally analyzes IPv4 only. Unsupported frames
        # such as ARP and IPv6 are skipped instead of creating blank endpoints.
        if IP not in packet:
            continue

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

        parsed_packets.append(
            PacketInfo(
                packet_number=index,
                timestamp=float(packet.time),
                source_ip=source_ip,
                destination_ip=destination_ip,
                protocol=protocol,
                source_port=source_port,
                destination_port=destination_port,
                length=len(packet),
            )
        )

    if not parsed_packets:
        raise EmptyCaptureError(
            "Capture contains no supported IPv4 packets."
        )

    return parsed_packets