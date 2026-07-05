from backend.app.analysis.analyzer import analyze_packets
from backend.app.analysis.conversation_engine import build_conversations
from backend.app.analysis.device_profiler import build_device_profiles
from backend.app.analysis.network_story import generate_network_story
from backend.app.analysis.timeline_engine import build_timeline
from backend.app.models.conversation import Conversation
from backend.app.models.packet_info import PacketInfo


def _packet(
    number: int,
    *,
    timestamp: float,
    source_ip: str,
    destination_ip: str,
    protocol: str = "TCP",
    source_port: int | None = 50000,
    destination_port: int | None = 443,
    length: int = 60,
) -> PacketInfo:
    return PacketInfo(
        packet_number=number,
        timestamp=timestamp,
        source_ip=source_ip,
        destination_ip=destination_ip,
        protocol=protocol,
        source_port=source_port,
        destination_port=destination_port,
        length=length,
    )


def test_analyzer_ranks_equal_counts_by_label() -> None:
    packets = [
        _packet(
            1,
            timestamp=1.0,
            source_ip="192.0.2.2",
            destination_ip="198.51.100.2",
            protocol="UDP",
        ),
        _packet(
            2,
            timestamp=2.0,
            source_ip="192.0.2.1",
            destination_ip="198.51.100.1",
            protocol="TCP",
        ),
    ]

    analysis = analyze_packets(packets)

    assert list(analysis["protocol_distribution"]) == ["TCP", "UDP"]
    assert list(analysis["top_source_ips"]) == [
        "192.0.2.1",
        "192.0.2.2",
    ]
    assert list(analysis["top_destination_ips"]) == [
        "198.51.100.1",
        "198.51.100.2",
    ]


def test_device_profiles_break_activity_ties_by_ip() -> None:
    packets = [
        _packet(
            1,
            timestamp=1.0,
            source_ip="192.0.2.2",
            destination_ip="198.51.100.2",
        ),
        _packet(
            2,
            timestamp=2.0,
            source_ip="192.0.2.1",
            destination_ip="198.51.100.1",
        ),
    ]

    profiles = build_device_profiles(packets)

    assert [profile.ip_address for profile in profiles] == [
        "192.0.2.1",
        "192.0.2.2",
        "198.51.100.1",
        "198.51.100.2",
    ]


def test_conversations_break_timestamp_ties_by_endpoint() -> None:
    packets = [
        _packet(
            1,
            timestamp=1.0,
            source_ip="192.0.2.2",
            destination_ip="198.51.100.2",
        ),
        _packet(
            2,
            timestamp=1.0,
            source_ip="192.0.2.1",
            destination_ip="198.51.100.1",
        ),
    ]

    conversations = build_conversations(packets)

    assert [conversation.source_ip for conversation in conversations] == [
        "192.0.2.1",
        "192.0.2.2",
    ]


def test_story_breaks_timestamp_ties_by_endpoint() -> None:
    conversations = [
        Conversation(
            source_ip="192.0.2.2",
            destination_ip="198.51.100.2",
            source_port=50000,
            destination_port=443,
            protocol="TCP",
            packet_count=1,
            total_bytes=60,
            start_time=1.0,
            end_time=1.0,
            duration=0.0,
        ),
        Conversation(
            source_ip="192.0.2.1",
            destination_ip="198.51.100.1",
            source_port=50000,
            destination_port=443,
            protocol="TCP",
            packet_count=1,
            total_bytes=60,
            start_time=1.0,
            end_time=1.0,
            duration=0.0,
        ),
    ]

    story = generate_network_story(conversations)

    assert story[0].description.startswith("192.0.2.1:50000")
    assert story[1].description.startswith("192.0.2.2:50000")
    assert [event.order for event in story] == [1, 2]


def test_timeline_breaks_timestamp_ties_by_endpoint() -> None:
    packets = [
        _packet(
            1,
            timestamp=1.0,
            source_ip="192.0.2.2",
            destination_ip="198.51.100.2",
        ),
        _packet(
            2,
            timestamp=1.0,
            source_ip="192.0.2.1",
            destination_ip="198.51.100.1",
        ),
    ]

    timeline = build_timeline(packets)

    assert [event.source_ip for event in timeline] == [
        "192.0.2.1",
        "192.0.2.2",
    ]
