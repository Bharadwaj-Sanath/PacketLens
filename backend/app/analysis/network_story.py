from backend.app.models.conversation import Conversation
from backend.app.models.story_event import StoryEvent


def _endpoint(ip: str, port: int | None) -> str:
    return (f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}") if port is not None else ip


def _directional_sentence(
    conversation: Conversation,
    traffic_phrase: str,
) -> str:
    source = _endpoint(conversation.source_ip, conversation.source_port)
    destination = _endpoint(
        conversation.destination_ip,
        conversation.destination_port,
    )

    if conversation.directionality == "bidirectional":
        return f"{source} and {destination} exchanged {traffic_phrase}."

    if conversation.directionality == "multicast":
        return (
            f"{source} sent {traffic_phrase} to multicast address "
            f"{destination}."
        )

    if conversation.directionality in {"broadcast", "broadcast-like"}:
        return (
            f"{source} sent {traffic_phrase} to broadcast address "
            f"{destination}."
        )

    return f"{source} sent {traffic_phrase} to {destination}."


def _protocol_description(conversation: Conversation) -> tuple[str, str]:
    source = _endpoint(conversation.source_ip, conversation.source_port)
    destination = _endpoint(
        conversation.destination_ip,
        conversation.destination_port,
    )
    packet_word = "packet" if conversation.packet_count == 1 else "packets"
    totals = (
        f"{conversation.packet_count} {packet_word}, "
        f"{conversation.total_bytes} bytes."
    )

    if conversation.protocol.endswith("-associated"):
        label = conversation.protocol.removesuffix("-associated")
        return (
            f"{label}-Associated Traffic",
            f"{_directional_sentence(conversation, f'traffic associated with {label}')} "
            f"{totals}",
        )

    if conversation.protocol == "ARP":
        return (
            "ARP Activity",
            (
                f"ARP traffic used {conversation.source_ip} as the sender "
                f"address and referenced {conversation.destination_ip} as "
                f"the target address. {totals}"
            ),
        )

    if conversation.protocol == "CMP over HTTP":
        return (
            "CMP over HTTP Flow",
            (
                f"The flow between {source} and {destination} was classified "
                f"as CMP over HTTP. It contained {totals.lower()}"
            ),
        )

    if conversation.protocol in {
        "DNS",
        "HTTP",
        "HTTPS",
        "SSH",
        "SIP",
        "SSDP",
    }:
        return (
            f"{conversation.protocol} Traffic",
            f"{_directional_sentence(conversation, f'traffic labelled {conversation.protocol}')} "
            f"{totals}",
        )

    if conversation.protocol in {"ICMP", "ICMPv6"}:
        return (
            f"{conversation.protocol} Traffic",
            f"{_directional_sentence(conversation, f'{conversation.protocol} traffic')} "
            f"{totals}",
        )

    return (
        f"{conversation.protocol} Flow",
        f"{_directional_sentence(conversation, f'{conversation.protocol} traffic')} "
        f"{totals}",
    )


def generate_network_story(
    conversations: list[Conversation],
) -> list[StoryEvent]:
    ordered = sorted(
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

    story: list[StoryEvent] = []
    for index, conversation in enumerate(ordered, start=1):
        title, description = _protocol_description(conversation)
        story.append(
            StoryEvent(
                order=index,
                title=title,
                description=description,
            )
        )

    return story
