from backend.app.analysis.conversation_engine import build_conversations
from backend.app.analysis.network_story import generate_network_story
from backend.app.models.conversation import Conversation
from backend.app.models.packet_info import PacketInfo


def test_conversations_with_none_ports_sort_and_group() -> None:
    packets = [
        PacketInfo(
            packet_number=1,
            timestamp=10.0,
            source_ip="192.0.2.10",
            destination_ip="192.0.2.10",
            protocol="UDP",
            source_port=None,
            destination_port=5353,
            length=60,
        ),
        PacketInfo(
            packet_number=2,
            timestamp=11.5,
            source_ip="192.0.2.10",
            destination_ip="192.0.2.10",
            protocol="UDP",
            source_port=5353,
            destination_port=None,
            length=70,
        ),
    ]

    conversations = build_conversations(packets)

    assert len(conversations) == 1
    assert conversations[0].packet_count == 2
    assert conversations[0].total_bytes == 130
    assert conversations[0].duration == 1.5


def test_generic_story_omits_only_missing_ports() -> None:
    conversations = [
        Conversation(
            source_ip="192.0.2.10",
            destination_ip="198.51.100.20",
            source_port=None,
            destination_port=5353,
            protocol="UDP",
            packet_count=2,
            total_bytes=130,
            start_time=10.0,
            end_time=11.5,
            duration=1.5,
        ),
        Conversation(
            source_ip="203.0.113.10",
            destination_ip="203.0.113.20",
            source_port=4444,
            destination_port=None,
            protocol="TCP",
            packet_count=3,
            total_bytes=240,
            start_time=12.0,
            end_time=12.0,
            duration=0.0,
        ),
    ]

    story = generate_network_story(conversations)

    assert story[0].description == (
        "192.0.2.10 communicated with 198.51.100.20:5353. "
        "2 packets, 130 bytes."
    )
    assert story[1].description == (
        "203.0.113.10:4444 communicated with 203.0.113.20. "
        "3 packets, 240 bytes."
    )
    assert all(":None" not in event.description for event in story)
