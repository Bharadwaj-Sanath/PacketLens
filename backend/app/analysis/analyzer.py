from collections import Counter
from collections.abc import Hashable

from backend.app.models.packet_info import PacketInfo


def _rank_counts(counter: Counter[Hashable], limit: int | None = None) -> dict:
    ranked = sorted(
        counter.items(),
        key=lambda item: (-item[1], str(item[0])),
    )

    if limit is not None:
        ranked = ranked[:limit]

    return dict(ranked)


def analyze_packets(packets: list[PacketInfo]) -> dict:
    protocol_counter = Counter()
    source_counter = Counter()
    destination_counter = Counter()

    for packet in packets:
        protocol_counter[packet.protocol] += 1
        source_counter[packet.source_ip] += 1
        destination_counter[packet.destination_ip] += 1

    return {
        "total_packets": len(packets),
        "protocol_distribution": _rank_counts(protocol_counter),
        "top_source_ips": _rank_counts(source_counter, limit=10),
        "top_destination_ips": _rank_counts(destination_counter, limit=10),
    }
