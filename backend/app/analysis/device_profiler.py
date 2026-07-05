from backend.app.models.device_profile import DeviceProfile
from backend.app.models.packet_info import PacketInfo


def build_device_profiles(
    packets: list[PacketInfo],
) -> list[DeviceProfile]:

    devices: dict[str, dict] = {}

    def get_device(ip: str, timestamp: float):

        if ip not in devices:
            devices[ip] = {
                "packets_sent": 0,
                "packets_received": 0,
                "bytes_sent": 0,
                "bytes_received": 0,
                "protocols": set(),
                "ports": set(),
                "first_seen": timestamp,
                "last_seen": timestamp,
            }

        return devices[ip]

    for packet in packets:

        sender = get_device(packet.source_ip, packet.timestamp)
        receiver = get_device(packet.destination_ip, packet.timestamp)

        sender["packets_sent"] += 1
        sender["bytes_sent"] += packet.length

        receiver["packets_received"] += 1
        receiver["bytes_received"] += packet.length

        sender["protocols"].add(packet.protocol)
        receiver["protocols"].add(packet.protocol)

        if packet.source_port is not None:
            sender["ports"].add(packet.source_port)

        if packet.destination_port is not None:
            receiver["ports"].add(packet.destination_port)

        sender["first_seen"] = min(sender["first_seen"], packet.timestamp)
        sender["last_seen"] = max(sender["last_seen"], packet.timestamp)

        receiver["first_seen"] = min(receiver["first_seen"], packet.timestamp)
        receiver["last_seen"] = max(receiver["last_seen"], packet.timestamp)

    profiles = []

    for ip, data in devices.items():

        profiles.append(
            DeviceProfile(
                ip_address=ip,
                packets_sent=data["packets_sent"],
                packets_received=data["packets_received"],
                bytes_sent=data["bytes_sent"],
                bytes_received=data["bytes_received"],
                protocols=sorted(data["protocols"]),
                ports=sorted(data["ports"]),
                first_seen=data["first_seen"],
                last_seen=data["last_seen"],
            )
        )

    return sorted(
        profiles,
        key=lambda profile: (
            -(profile.packets_sent + profile.packets_received),
            -(profile.bytes_sent + profile.bytes_received),
            profile.ip_address,
        ),
    )
