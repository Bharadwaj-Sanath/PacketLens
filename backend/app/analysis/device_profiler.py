import ipaddress

from backend.app.models.device_profile import DeviceProfile
from backend.app.models.packet_info import PacketInfo

DOCUMENTATION_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)


def classify_endpoint(address: str) -> str:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return "unknown"

    if ip.is_unspecified:
        return "unspecified"
    if ip.is_loopback:
        return "loopback"
    if ip.is_multicast:
        return "multicast"
    if any(ip in network for network in DOCUMENTATION_NETWORKS):
        return "documentation"
    if isinstance(ip, ipaddress.IPv4Address):
        if address == "255.255.255.255":
            return "broadcast"
        # The subnet mask is not present in a packet capture. ``.255`` is only
        # a broadcast-like hint, not a definitive directed-broadcast verdict.
        if int(address.rsplit(".", 1)[-1]) == 255:
            return "broadcast-like"
    if ip.is_link_local:
        return "link-local"
    if ip.is_private:
        return "internal"
    if ip.is_reserved:
        return "reserved"
    return "public"


def build_device_profiles(
    packets: list[PacketInfo],
) -> list[DeviceProfile]:
    endpoints: dict[str, dict] = {}

    def get_endpoint(ip: str, timestamp: float):
        if ip not in endpoints:
            endpoints[ip] = {
                "packets_sent": 0,
                "packets_received": 0,
                "packets_observed": 0,
                "bytes_sent": 0,
                "bytes_received": 0,
                "bytes_observed": 0,
                "protocols": set(),
                "ports": set(),
                "first_seen": timestamp,
                "last_seen": timestamp,
            }
        return endpoints[ip]

    for packet in packets:
        sender = get_endpoint(packet.source_ip, packet.timestamp)
        sender["packets_sent"] += 1
        sender["bytes_sent"] += packet.length
        sender["packets_observed"] += 1
        sender["bytes_observed"] += packet.length
        sender["protocols"].add(packet.protocol)

        if packet.source_port is not None:
            sender["ports"].add(packet.source_port)

        sender["first_seen"] = min(sender["first_seen"], packet.timestamp)
        sender["last_seen"] = max(sender["last_seen"], packet.timestamp)

        # A loopback/self-addressed packet should contribute one observation,
        # not two observations. It still appears once in each directional role.
        if packet.destination_ip == packet.source_ip:
            sender["packets_received"] += 1
            sender["bytes_received"] += packet.length
            if packet.destination_port is not None:
                sender["ports"].add(packet.destination_port)
            continue

        receiver = get_endpoint(packet.destination_ip, packet.timestamp)
        receiver["packets_received"] += 1
        receiver["bytes_received"] += packet.length
        receiver["packets_observed"] += 1
        receiver["bytes_observed"] += packet.length
        receiver["protocols"].add(packet.protocol)

        if packet.destination_port is not None:
            receiver["ports"].add(packet.destination_port)

        receiver["first_seen"] = min(receiver["first_seen"], packet.timestamp)
        receiver["last_seen"] = max(receiver["last_seen"], packet.timestamp)

    profiles = [
        DeviceProfile(
            ip_address=ip,
            endpoint_kind=classify_endpoint(ip),
            packets_sent=data["packets_sent"],
            packets_received=data["packets_received"],
            packets_observed=data["packets_observed"],
            bytes_sent=data["bytes_sent"],
            bytes_received=data["bytes_received"],
            bytes_observed=data["bytes_observed"],
            protocols=sorted(data["protocols"]),
            ports=sorted(data["ports"]),
            first_seen=data["first_seen"],
            last_seen=data["last_seen"],
        )
        for ip, data in endpoints.items()
    ]

    return sorted(
        profiles,
        key=lambda profile: (
            -profile.packets_observed,
            -profile.bytes_observed,
            profile.ip_address,
        ),
    )
