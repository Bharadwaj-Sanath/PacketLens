from backend.app.analysis.device_profiler import build_device_profiles
from backend.app.parser.pcap_parser import parse_pcap


def main():

    packets = parse_pcap("sample_pcaps/packetlens-demo.pcap")

    profiles = build_device_profiles(packets)

    print(f"\nDevices Found: {len(profiles)}\n")

    for profile in profiles[:10]:
        print(profile)
        print("-" * 80)


if __name__ == "__main__":
    main()
