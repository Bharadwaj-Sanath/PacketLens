from collections import Counter
from backend.app.models.packet_info import PacketInfo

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
        "protocol_distribution": dict(protocol_counter),
        "top_source_ips": dict(source_counter.most_common(10)),
        "top_destination_ips": dict(destination_counter.most_common(10)),
    }
