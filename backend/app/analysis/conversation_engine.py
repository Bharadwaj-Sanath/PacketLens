import ipaddress

from backend.app.models.conversation import Conversation
from backend.app.models.packet_info import PacketInfo


def _sortable_endpoint(endpoint: tuple[str, int | None]) -> tuple[str, int]:
    return (
        endpoint[0],
        endpoint[1] if endpoint[1] is not None else -1,
    )


def _conversation_sort_key(conversation: Conversation) -> tuple:
    return (
        conversation.start_time,
        conversation.source_ip,
        conversation.source_port if conversation.source_port is not None else -1,
        conversation.destination_ip,
        (
            conversation.destination_port
            if conversation.destination_port is not None
            else -1
        ),
        conversation.protocol,
    )


def _endpoint_kind(address: str) -> str:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return "unicast"

    if ip.is_multicast:
        return "multicast"

    if isinstance(ip, ipaddress.IPv4Address):
        if address == "255.255.255.255":
            return "broadcast"
        if address.endswith(".255"):
            return "broadcast-like"

    return "unicast"


def _directionality(conversation: Conversation) -> str:
    destination_kind = _endpoint_kind(conversation.destination_ip)

    if destination_kind in {"multicast", "broadcast", "broadcast-like"}:
        return destination_kind

    if conversation.reverse_packet_count > 0:
        return "bidirectional"

    return "unidirectional"


def _matches_first_direction(
    conversation: Conversation,
    packet: PacketInfo,
) -> bool:
    return (
        packet.source_ip == conversation.source_ip
        and packet.destination_ip == conversation.destination_ip
        and packet.source_port == conversation.source_port
        and packet.destination_port == conversation.destination_port
    )


def conversation_key(
    source_ip: str,
    source_port: int | None,
    destination_ip: str,
    destination_port: int | None,
    protocol: str,
) -> tuple:
    """Return the canonical key shared by flow and event reconstruction."""
    endpoint1 = (source_ip, source_port)
    endpoint2 = (destination_ip, destination_port)

    return (
        tuple(
            sorted(
                [endpoint1, endpoint2],
                key=_sortable_endpoint,
            )
        ),
        protocol,
    )


def conversation_key_for_packet(packet: PacketInfo) -> tuple:
    return conversation_key(
        packet.source_ip,
        packet.source_port,
        packet.destination_ip,
        packet.destination_port,
        packet.protocol,
    )


def build_conversations(
    packets: list[PacketInfo],
) -> list[Conversation]:
    conversations: dict = {}

    for packet in packets:
        key = conversation_key_for_packet(packet)

        if key not in conversations:
            conversation = Conversation(
                source_ip=packet.source_ip,
                destination_ip=packet.destination_ip,
                source_port=packet.source_port,
                destination_port=packet.destination_port,
                protocol=packet.protocol,
                packet_count=1,
                total_bytes=packet.length,
                start_time=packet.timestamp,
                end_time=packet.timestamp,
                duration=0.0,
                forward_packet_count=1,
                reverse_packet_count=0,
            )
            conversation.directionality = _directionality(conversation)
            conversations[key] = conversation
            continue

        conversation = conversations[key]
        conversation.packet_count += 1
        conversation.total_bytes += packet.length

        if _matches_first_direction(conversation, packet):
            conversation.forward_packet_count += 1
        else:
            conversation.reverse_packet_count += 1

        if packet.timestamp < conversation.start_time:
            conversation.start_time = packet.timestamp

        if packet.timestamp > conversation.end_time:
            conversation.end_time = packet.timestamp

        conversation.duration = round(
            conversation.end_time - conversation.start_time,
            6,
        )
        conversation.directionality = _directionality(conversation)

    return sorted(
        conversations.values(),
        key=_conversation_sort_key,
    )
