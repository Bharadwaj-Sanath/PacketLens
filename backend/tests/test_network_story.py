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
        "192.0.2.10 sent UDP traffic to 198.51.100.20:5353. "
        "2 packets, 130 bytes."
    )
    assert story[1].description == (
        "203.0.113.10:4444 sent TCP traffic to 203.0.113.20. "
        "3 packets, 240 bytes."
    )
    assert all(":None" not in event.description for event in story)


def test_named_protocol_story_avoids_unproven_session_claims() -> None:
    conversations = [
        Conversation(
            source_ip="192.0.2.10",
            destination_ip="192.0.2.53",
            source_port=53000,
            destination_port=53,
            protocol="DNS",
            packet_count=2,
            total_bytes=150,
            start_time=10.0,
            end_time=10.5,
            duration=0.5,
        ),
        Conversation(
            source_ip="198.51.100.20",
            destination_ip="203.0.113.30",
            source_port=50000,
            destination_port=443,
            protocol="HTTPS",
            packet_count=4,
            total_bytes=320,
            start_time=11.0,
            end_time=12.0,
            duration=1.0,
        ),
    ]

    story = generate_network_story(conversations)

    assert story[0].title == "DNS Traffic"
    assert "queried" not in story[0].description.lower()
    assert story[1].title == "HTTPS Traffic"
    assert "established" not in story[1].description.lower()
    assert "encrypted" not in story[1].description.lower()


def test_multicast_story_uses_directional_wording() -> None:
    conversations = [
        Conversation(
            source_ip="192.0.2.10",
            destination_ip="239.255.255.250",
            source_port=50000,
            destination_port=1900,
            protocol="SSDP-associated",
            packet_count=4,
            total_bytes=848,
            start_time=10.0,
            end_time=11.0,
            duration=1.0,
            forward_packet_count=4,
            reverse_packet_count=0,
            directionality="multicast",
        )
    ]

    story = generate_network_story(conversations)

    assert story[0].description == (
        "192.0.2.10:50000 sent traffic associated with SSDP to multicast "
        "address 239.255.255.250:1900. 4 packets, 848 bytes."
    )


def test_cmp_story_describes_a_flow_classification() -> None:
    conversations = [
        Conversation(
            source_ip="127.0.0.1",
            destination_ip="127.0.0.1",
            source_port=59935,
            destination_port=8080,
            protocol="CMP over HTTP",
            packet_count=17,
            total_bytes=3851,
            start_time=10.0,
            end_time=10.1,
            duration=0.1,
            forward_packet_count=8,
            reverse_packet_count=9,
            directionality="bidirectional",
        )
    ]

    story = generate_network_story(conversations)

    assert story[0].title == "CMP over HTTP Flow"
    assert story[0].description == (
        "The flow between 127.0.0.1:59935 and 127.0.0.1:8080 was "
        "classified as CMP over HTTP. It contained 17 packets, 3851 bytes."
    )
