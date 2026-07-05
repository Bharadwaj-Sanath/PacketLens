from backend.app.models.conversation import Conversation
from backend.app.models.packet_info import PacketInfo

def build_conversations(
    packets: list[PacketInfo],
) -> list[Conversation]:

    conversations: dict = {}

    for packet in packets:

        endpoint1 = (packet.source_ip, packet.source_port)
        endpoint2 = (packet.destination_ip, packet.destination_port)

        # Sort key converts None → -1 so tuples are always comparable.
        def _sortable(endpoint):
            return (endpoint[0], endpoint[1] if endpoint[1] is not None else -1)

        key = (
            tuple(sorted([endpoint1, endpoint2], key=_sortable)),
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

    return list(conversations.values())
