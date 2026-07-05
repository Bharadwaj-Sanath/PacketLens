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


def build_conversations(
    packets: list[PacketInfo],
) -> list[Conversation]:
    conversations: dict = {}

    for packet in packets:
        endpoint1 = (packet.source_ip, packet.source_port)
        endpoint2 = (packet.destination_ip, packet.destination_port)

        key = (
            tuple(
                sorted(
                    [endpoint1, endpoint2],
                    key=_sortable_endpoint,
                )
            ),
            packet.protocol,
        )

        if key not in conversations:
            conversations[key] = Conversation(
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
            )
        else:
            conversation = conversations[key]

            conversation.packet_count += 1
            conversation.total_bytes += packet.length

            if packet.timestamp < conversation.start_time:
                conversation.start_time = packet.timestamp

            if packet.timestamp > conversation.end_time:
                conversation.end_time = packet.timestamp

            conversation.duration = round(
                conversation.end_time - conversation.start_time,
                6,
            )

    return sorted(
        conversations.values(),
        key=_conversation_sort_key,
    )
