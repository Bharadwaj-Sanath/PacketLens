from backend.app.models.packet_info import PacketInfo
from backend.app.models.timeline_event import TimelineEvent


def build_timeline(
    packets: list[PacketInfo],
) -> list[TimelineEvent]:
    timeline = [
        TimelineEvent(
            timestamp=packet.timestamp,
            source_ip=packet.source_ip,
            destination_ip=packet.destination_ip,
            protocol=packet.protocol,
        )
        for packet in packets
    ]

    timeline.sort(
        key=lambda event: (
            event.timestamp,
            event.source_ip,
            event.destination_ip,
            event.protocol,
        )
    )

    return timeline
