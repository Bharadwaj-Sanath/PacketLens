import json

from backend.app.analysis.timeline_engine import build_timeline
from backend.app.models.packet_info import PacketInfo


def test_timeline_is_sorted_and_uses_compact_records() -> None:
    packets = [
        PacketInfo(
            packet_number=1,
            timestamp=11.0,
            source_ip="198.51.100.20",
            destination_ip="203.0.113.30",
            protocol="HTTPS",
            source_port=50000,
            destination_port=443,
            length=90,
        ),
        PacketInfo(
            packet_number=2,
            timestamp=10.0,
            source_ip="192.0.2.10",
            destination_ip="192.0.2.53",
            protocol="DNS",
            source_port=53000,
            destination_port=53,
            length=70,
        ),
        PacketInfo(
            packet_number=3,
            timestamp=10.5,
            source_ip="192.0.2.53",
            destination_ip="192.0.2.10",
            protocol="DNS",
            source_port=53,
            destination_port=53000,
            length=80,
        ),
    ]

    timeline = build_timeline(packets)

    assert [event.timestamp for event in timeline] == [10.0, 10.5, 11.0]
    assert [event.protocol for event in timeline] == [
        "DNS",
        "DNS",
        "HTTPS",
    ]
    assert timeline[0].model_dump() == {
        "timestamp": 10.0,
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.53",
        "protocol": "DNS",
    }


def test_compact_timeline_payload_stays_within_size_budget() -> None:
    packets = [
        PacketInfo(
            packet_number=index + 1,
            timestamp=1_700_000_000 + index / 1000,
            source_ip="192.0.2.10",
            destination_ip="198.51.100.20",
            protocol="HTTPS",
            source_port=50_000,
            destination_port=443,
            length=60,
        )
        for index in range(1000)
    ]

    payload = [event.model_dump() for event in build_timeline(packets)]
    encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")

    assert len(encoded) < 115_000
    expected_fields = {
        "timestamp",
        "source_ip",
        "destination_ip",
        "protocol",
    }
    assert all(set(event) == expected_fields for event in payload)
