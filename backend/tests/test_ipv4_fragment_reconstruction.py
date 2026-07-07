from pathlib import Path

from scapy.layers.inet import ICMP, IP, fragment
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from backend.app.analysis.conversation_engine import build_conversations
from backend.app.analysis.reconstruction_engine import reconstruct_events
from backend.app.models.packet_info import PacketInfo
from backend.app.parser.pcap_parser import parse_capture


def _fragment_packet(
    number: int,
    *,
    offset: int,
    payload_bytes: int,
    more_fragments: bool,
    timestamp: float | None = None,
    fragment_id: int = 4242,
    payload_hash: str | None = None,
    truncated: bool = False,
) -> PacketInfo:
    return PacketInfo(
        packet_number=number,
        timestamp=float(number) if timestamp is None else timestamp,
        source_ip="192.0.2.10",
        destination_ip="198.51.100.20",
        protocol="ICMP",
        network_layer="IPv4",
        transport_protocol="ICMP",
        ip_protocol_number=1,
        length=payload_bytes + 34,
        fragment_id=fragment_id,
        fragment_offset=offset,
        more_fragments=more_fragments,
        ip_header_bytes=20,
        ip_total_length=payload_bytes + 20,
        ip_payload_bytes=payload_bytes,
        captured_ip_payload_bytes=(
            payload_bytes - 8 if truncated else payload_bytes
        ),
        ip_payload_truncated=truncated,
        fragment_payload_sha256=(
            payload_hash or f"hash-{offset}-{payload_bytes}"
        ),
    )


def _fragment_events(packets: list[PacketInfo]):
    result = reconstruct_events(packets, build_conversations(packets))
    return [
        event for event in result.events if event.category == "fragmentation"
    ]


def test_complete_fragment_set_is_reconstructed() -> None:
    packets = [
        _fragment_packet(
            1,
            offset=0,
            payload_bytes=976,
            more_fragments=True,
        ),
        _fragment_packet(
            2,
            offset=976,
            payload_bytes=432,
            more_fragments=False,
        ),
    ]

    events = _fragment_events(packets)

    assert len(events) == 1
    event = events[0]
    assert event.event_type == "ipv4_fragment_set_reconstructed"
    assert event.status == "matched"
    assert event.evidence.packet_numbers == [1, 2]
    assert event.attributes["reassembly_status"] == "complete"
    assert event.attributes["expected_payload_bytes"] == 1408
    assert event.attributes["covered_payload_bytes"] == 1408
    assert event.attributes["gaps"] == []
    assert event.attributes["overlaps"] == []


def test_out_of_order_fragment_set_remains_complete() -> None:
    packets = [
        _fragment_packet(
            1,
            offset=976,
            payload_bytes=432,
            more_fragments=False,
            timestamp=1.0,
        ),
        _fragment_packet(
            2,
            offset=0,
            payload_bytes=976,
            more_fragments=True,
            timestamp=2.0,
        ),
    ]

    event = _fragment_events(packets)[0]

    assert event.status == "matched"
    assert event.attributes["reassembly_status"] == "complete"
    assert event.attributes["out_of_order"] is True


def test_missing_initial_fragment_is_reported() -> None:
    packets = [
        _fragment_packet(
            1,
            offset=976,
            payload_bytes=432,
            more_fragments=False,
        )
    ]

    event = _fragment_events(packets)[0]

    assert event.status == "incomplete"
    assert event.attributes["reassembly_status"] == (
        "incomplete_missing_initial_fragment"
    )
    assert event.attributes["has_initial_fragment"] is False


def test_missing_terminal_fragment_is_reported() -> None:
    packets = [
        _fragment_packet(
            1,
            offset=0,
            payload_bytes=976,
            more_fragments=True,
        )
    ]

    event = _fragment_events(packets)[0]

    assert event.status == "incomplete"
    assert event.attributes["reassembly_status"] == (
        "incomplete_missing_terminal_fragment"
    )
    assert event.attributes["has_terminal_fragment"] is False


def test_fragment_gap_is_reported() -> None:
    packets = [
        _fragment_packet(
            1,
            offset=0,
            payload_bytes=800,
            more_fragments=True,
        ),
        _fragment_packet(
            2,
            offset=808,
            payload_bytes=200,
            more_fragments=False,
        ),
    ]

    event = _fragment_events(packets)[0]

    assert event.status == "incomplete"
    assert event.attributes["reassembly_status"] == "incomplete_gap"
    assert event.attributes["gaps"] == [
        {"start": 800, "end": 808, "length": 8}
    ]


def test_fragment_overlap_is_reported() -> None:
    packets = [
        _fragment_packet(
            1,
            offset=0,
            payload_bytes=800,
            more_fragments=True,
        ),
        _fragment_packet(
            2,
            offset=792,
            payload_bytes=216,
            more_fragments=False,
        ),
    ]

    event = _fragment_events(packets)[0]

    assert event.event_type == "ipv4_fragment_overlap_observed"
    assert event.status == "incomplete"
    assert event.attributes["reassembly_status"] == "ambiguous_overlap"
    assert event.attributes["overlaps"] == [
        {"start": 792, "end": 800, "length": 8}
    ]


def test_exact_duplicate_fragment_preserves_complete_status() -> None:
    packets = [
        _fragment_packet(
            1,
            offset=0,
            payload_bytes=976,
            more_fragments=True,
            payload_hash="initial",
        ),
        _fragment_packet(
            2,
            offset=0,
            payload_bytes=976,
            more_fragments=True,
            payload_hash="initial",
        ),
        _fragment_packet(
            3,
            offset=976,
            payload_bytes=432,
            more_fragments=False,
        ),
    ]

    event = _fragment_events(packets)[0]

    assert event.status == "matched"
    assert event.attributes["reassembly_status"] == (
        "complete_with_duplicates"
    )
    assert event.attributes["duplicate_fragment_count"] == 1
    assert event.attributes["unique_fragment_range_count"] == 2



def test_capture_truncated_fragment_set_is_reported() -> None:
    packets = [
        _fragment_packet(
            1,
            offset=0,
            payload_bytes=976,
            more_fragments=True,
        ),
        _fragment_packet(
            2,
            offset=976,
            payload_bytes=432,
            more_fragments=False,
            truncated=True,
        ),
    ]

    event = _fragment_events(packets)[0]

    assert event.status == "incomplete"
    assert event.attributes["reassembly_status"] == (
        "incomplete_truncated_capture"
    )
    assert event.attributes["capture_truncated"] is True
    assert event.attributes["payload_reassembled"] is False


def test_reused_ipv4_identification_starts_a_new_fragment_set() -> None:
    packets = [
        _fragment_packet(
            1,
            offset=0,
            payload_bytes=800,
            more_fragments=True,
            timestamp=1.0,
        ),
        _fragment_packet(
            2,
            offset=800,
            payload_bytes=200,
            more_fragments=False,
            timestamp=2.0,
        ),
        _fragment_packet(
            3,
            offset=0,
            payload_bytes=800,
            more_fragments=True,
            timestamp=3.0,
            payload_hash="second-initial",
        ),
        _fragment_packet(
            4,
            offset=800,
            payload_bytes=240,
            more_fragments=False,
            timestamp=4.0,
            payload_hash="second-final",
        ),
    ]

    events = _fragment_events(packets)

    assert len(events) == 2
    assert [event.evidence.packet_numbers for event in events] == [
        [1, 2],
        [3, 4],
    ]
    assert all(event.status == "matched" for event in events)


def test_parser_records_ipv4_fragment_payload_metadata(tmp_path: Path) -> None:
    datagram = (
        IP(src="192.0.2.10", dst="198.51.100.20", id=31337)
        / ICMP(type=8, code=0)
        / Raw(b"A" * 1800)
    )
    fragments = fragment(datagram, fragsize=976)
    capture_path = tmp_path / "fragments.pcap"
    wrpcap(
        str(capture_path),
        [
            Ether(
                src="02:00:00:00:00:01",
                dst="02:00:00:00:00:02",
            )
            / item
            for item in fragments
        ],
    )

    result = parse_capture(str(capture_path))
    parsed = result.packets

    assert len(parsed) == 2
    assert all(packet.fragment_id == 31337 for packet in parsed)
    assert parsed[0].fragment_offset == 0
    assert parsed[0].more_fragments is True
    assert parsed[0].ip_header_bytes == 20
    assert parsed[0].ip_payload_bytes == 976
    assert parsed[0].captured_ip_payload_bytes == 976
    assert parsed[0].ip_payload_truncated is False
    assert parsed[0].fragment_payload_sha256 is not None
    assert parsed[1].fragment_offset == 976
    assert parsed[1].more_fragments is False

    event = _fragment_events(parsed)[0]
    assert event.status == "matched"
    assert event.attributes["expected_payload_bytes"] == 1808
