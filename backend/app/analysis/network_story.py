from backend.app.models.conversation import Conversation
from backend.app.models.story_event import StoryEvent


def generate_network_story(
    conversations: list[Conversation],
) -> list[StoryEvent]:

    story: list[StoryEvent] = []

    conversations = sorted(
        conversations,
        key=lambda conversation: conversation.start_time,
    )

    for index, conversation in enumerate(conversations, start=1):

        if conversation.protocol == "DNS":

            title = "DNS Resolution"

            description = (
                f"{conversation.source_ip} queried DNS server "
                f"{conversation.destination_ip}."
            )

        elif conversation.protocol == "HTTPS":

            title = "Secure Connection"

            description = (
                f"{conversation.source_ip} established an HTTPS session "
                f"with {conversation.destination_ip}. "
                f"{conversation.packet_count} packets exchanged "
                f"({conversation.total_bytes} bytes)."
            )

        elif conversation.protocol == "HTTP":

            title = "Web Request"

            description = (
                f"{conversation.source_ip} communicated with "
                f"{conversation.destination_ip} using HTTP."
            )

        elif conversation.protocol == "SSH":

            title = "SSH Connection"

            description = (
                f"{conversation.source_ip} connected to "
                f"{conversation.destination_ip} using SSH."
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
