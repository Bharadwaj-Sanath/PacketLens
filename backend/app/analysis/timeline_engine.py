from backend.app.models.packet_info import PacketInfo
from backend.app.models.timeline_event import TimelineEvent


def build_timeline(
    packets: list[PacketInfo],
) -> list[TimelineEvent]:

    timeline: list[TimelineEvent] = []

    for packet in packets:

        event = packet.protocol
        description = f"{packet.protocol} traffic"

        if packet.protocol == "DNS":
            event = "DNS Query"
            description = (
                f"{packet.source_ip} contacted DNS server "
                f"{packet.destination_ip}"
            )

        elif packet.protocol == "HTTP":
            event = "HTTP Request"
            description = (
                f"{packet.source_ip} communicated with "
                f"{packet.destination_ip}"
            )

        elif packet.protocol == "HTTPS":
            event = "HTTPS Session"
            description = (
                f"Encrypted communication between "
                f"{packet.source_ip} and {packet.destination_ip}"
            )

        elif packet.protocol == "SSH":
            event = "SSH Connection"
            description = (
                f"SSH traffic between "
                f"{packet.source_ip} and {packet.destination_ip}"
            )

        elif packet.protocol == "ICMP":
            event = "ICMP"
            description = (
                f"ICMP traffic between "
                f"{packet.source_ip} and {packet.destination_ip}"
            )

        timeline.append(
            TimelineEvent(
                timestamp=packet.timestamp,
                source_ip=packet.source_ip,
                destination_ip=packet.destination_ip,
                protocol=packet.protocol,
                event=event,
                description=description,
            )
        )

    timeline.sort(key=lambda event: event.timestamp)

    return timeline
