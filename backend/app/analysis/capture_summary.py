from backend.app.models.capture_summary import CaptureSummary
from backend.app.models.packet_info import PacketInfo


def generate_capture_summary(
    packets: list[PacketInfo],
) -> CaptureSummary:

    if not packets:
        return CaptureSummary(
            total_packets=0,
            total_bytes=0,
            capture_duration=0,
            packets_per_second=0,
            unique_devices=0,
            unique_ports=0,
            average_packet_size=0,
            largest_packet=0,
            smallest_packet=0,
        )

    timestamps = [packet.timestamp for packet in packets]

    duration = max(timestamps) - min(timestamps)

    devices = set()

    ports = set()

    sizes = []

    for packet in packets:

        devices.add(packet.source_ip)
        devices.add(packet.destination_ip)

        if packet.source_port is not None:
            ports.add(packet.source_port)

        if packet.destination_port is not None:
            ports.add(packet.destination_port)

        sizes.append(packet.length)

    return CaptureSummary(
        total_packets=len(packets),
        total_bytes=sum(sizes),
        capture_duration=round(duration, 3),
        packets_per_second=round(
            len(packets) / duration, 2
        ) if duration > 0 else len(packets),
        unique_devices=len(devices),
        unique_ports=len(ports),
        average_packet_size=round(sum(sizes) / len(sizes), 2),
        largest_packet=max(sizes),
        smallest_packet=min(sizes),
    )
