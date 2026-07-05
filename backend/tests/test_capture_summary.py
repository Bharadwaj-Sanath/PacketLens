from backend.app.analysis.capture_summary import generate_capture_summary
from backend.app.models.packet_info import PacketInfo


def test_capture_summary_reports_exact_observed_bytes() -> None:
    packets = [
        PacketInfo(
            packet_number=1,
            timestamp=10.0,
            source_ip="192.0.2.10",
            destination_ip="198.51.100.20",
            protocol="TCP",
            source_port=50000,
            destination_port=443,
            length=60,
        ),
        PacketInfo(
            packet_number=2,
            timestamp=11.0,
            source_ip="198.51.100.20",
            destination_ip="192.0.2.10",
            protocol="TCP",
            source_port=443,
            destination_port=50000,
            length=90,
        ),
    ]

    summary = generate_capture_summary(packets)

    assert summary.total_packets == 2
    assert summary.total_bytes == 150
    assert summary.average_packet_size == 75


def test_empty_capture_summary_reports_zero_bytes() -> None:
    summary = generate_capture_summary([])

    assert summary.total_packets == 0
    assert summary.total_bytes == 0
