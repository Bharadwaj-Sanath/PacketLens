from backend.app.models.conversation import Conversation
from backend.app.models.story_event import StoryEvent


def generate_network_story(
    conversations: list[Conversation],
) -> list[StoryEvent]:

    story: list[StoryEvent] = []

    conversations = sorted(
        conversations,
        key=lambda conversation: (
            conversation.start_time,
            conversation.source_ip,
            conversation.source_port
            if conversation.source_port is not None
            else -1,
            conversation.destination_ip,
            conversation.destination_port
            if conversation.destination_port is not None
            else -1,
            conversation.protocol,
        ),
    )

    for index, conversation in enumerate(conversations, start=1):

        if conversation.protocol == "DNS":

            title = "DNS-Associated Traffic"

            description = (
                f"{conversation.source_ip} and "
                f"{conversation.destination_ip} exchanged traffic "
                f"associated with DNS. {conversation.packet_count} packets, "
                f"{conversation.total_bytes} bytes."
            )

        elif conversation.protocol == "HTTPS":

            title = "HTTPS-Associated Traffic"

            description = (
                f"{conversation.source_ip} and "
                f"{conversation.destination_ip} exchanged traffic "
                f"associated with HTTPS. {conversation.packet_count} packets, "
                f"{conversation.total_bytes} bytes."
            )

        elif conversation.protocol == "HTTP":

            title = "HTTP-Associated Traffic"

            description = (
                f"{conversation.source_ip} and "
                f"{conversation.destination_ip} exchanged traffic "
                f"associated with HTTP."
            )

        elif conversation.protocol == "SSH":

            title = "SSH-Associated Traffic"

            description = (
                f"{conversation.source_ip} and "
                f"{conversation.destination_ip} exchanged traffic "
                f"associated with SSH."
            )

        elif conversation.protocol == "ICMP":

            title = "ICMP Traffic"

            description = (
                f"ICMP packets exchanged between "
                f"{conversation.source_ip} and "
                f"{conversation.destination_ip}."
            )

        else:

            title = f"{conversation.protocol} Conversation"

            src = (
                f"{conversation.source_ip}:{conversation.source_port}"
                if conversation.source_port is not None
                else conversation.source_ip
            )

            dst = (
                f"{conversation.destination_ip}:{conversation.destination_port}"
                if conversation.destination_port is not None
                else conversation.destination_ip
            )

            description = (
                f"{src} communicated with {dst}. "
                f"{conversation.packet_count} packets, "
                f"{conversation.total_bytes} bytes."
            )

        story.append(
            StoryEvent(
                order=index,
                title=title,
                description=description,
            )
        )

    return story
