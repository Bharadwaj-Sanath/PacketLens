from backend.app.analysis.timeline_engine import build_timeline
from backend.app.parser.pcap_parser import parse_pcap


def main():

    packets = parse_pcap("sample_pcaps/test.pcap")

    timeline = build_timeline(packets)

    print(f"\nTimeline Events: {len(timeline)}\n")

    for event in timeline[:20]:
        print(event)
        print("-" * 80)


if __name__ == "__main__":
    main()
