from backend.app.models.capture_summary import CaptureSummary
from backend.app.models.packet_info import PacketInfo


def generate_capture_summary(
    packets: list[PacketInfo],
    *,
    total_frames: int | None = None,
    unsupported_frames: int = 0,
    total_frame_bytes: int | None = None,
    capture_duration: float | None = None,
) -> CaptureSummary:
    observed_frames = len(packets) if total_frames is None else total_frames
    analyzed_bytes = sum(packet.length for packet in packets)
    observed_bytes = (
        analyzed_bytes if total_frame_bytes is None else total_frame_bytes
    )

    if not packets:
        return CaptureSummary(
            total_packets=0,
            total_frames=observed_frames,
            unsupported_frames=unsupported_frames,
            total_bytes=observed_bytes,
            analyzed_bytes=0,
            capture_duration=round(capture_duration or 0.0, 6),
            packets_per_second=0,
            unique_endpoints=0,
            unique_devices=0,
            unique_ports=0,
            average_packet_size=0,
            largest_packet=0,
            smallest_packet=0,
        )

    timestamps = [packet.timestamp for packet in packets]
    analyzed_duration = max(timestamps) - min(timestamps)
    effective_duration = (
        analyzed_duration if capture_duration is None else capture_duration
    )
    endpoints: set[str] = set()
    ports: set[int] = set()
    sizes: list[int] = []

    for packet in packets:
        endpoints.add(packet.source_ip)
        endpoints.add(packet.destination_ip)

        if packet.source_port is not None:
            ports.add(packet.source_port)

        if packet.destination_port is not None:
            ports.add(packet.destination_port)

        sizes.append(packet.length)

    endpoint_count = len(endpoints)

    return CaptureSummary(
        total_packets=len(packets),
        total_frames=observed_frames,
        unsupported_frames=unsupported_frames,
        total_bytes=observed_bytes,
        analyzed_bytes=analyzed_bytes,
        capture_duration=round(effective_duration, 6),
        packets_per_second=(
            round(len(packets) / effective_duration, 2)
            if effective_duration > 0
            else len(packets)
        ),
        unique_endpoints=endpoint_count,
        unique_devices=endpoint_count,
        unique_ports=len(ports),
        average_packet_size=round(analyzed_bytes / len(sizes), 2),
        largest_packet=max(sizes),
        smallest_packet=min(sizes),
    )
