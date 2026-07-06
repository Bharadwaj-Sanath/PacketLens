from __future__ import annotations

import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient
from scapy.config import conf

conf.ipv6_enabled = False

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

PROJECT_ROOT = Path(__file__).resolve().parents[3]
SAMPLE_PCAP_PATH = PROJECT_ROOT / "sample_pcaps" / "test.pcap"
SAMPLE_RESPONSE_PATH = (
    PROJECT_ROOT / "frontend" / "public" / "test_upload_response.json"
)
BASE_TIMESTAMP = 946684800.0

DOC_CLIENT = "192.0.2.10"
DOC_DNS = "192.0.2.53"
DOC_WORKSTATION = "198.51.100.25"
DOC_SERVICE = "203.0.113.80"
DOC_SENSOR = "198.51.100.50"
DOC_GATEWAY = "192.0.2.1"

CLIENT_MAC = "02:00:00:00:00:10"
DNS_MAC = "02:00:00:00:00:53"
WORKSTATION_MAC = "02:00:00:00:00:25"
SERVICE_MAC = "02:00:00:00:00:80"
SENSOR_MAC = "02:00:00:00:00:50"
GATEWAY_MAC = "02:00:00:00:00:01"


def _stamp(packet, offset: float):
    packet.time = BASE_TIMESTAMP + offset
    return packet


def build_packets():
    return [
        _stamp(
            Ether(src=CLIENT_MAC, dst=DNS_MAC)
            / IP(src=DOC_CLIENT, dst=DOC_DNS)
            / UDP(sport=53000, dport=53)
            / Raw(load=b"packetlens synthetic dns request"),
            0.0,
        ),
        _stamp(
            Ether(src=DNS_MAC, dst=CLIENT_MAC)
            / IP(src=DOC_DNS, dst=DOC_CLIENT)
            / UDP(sport=53, dport=53000)
            / Raw(load=b"packetlens synthetic dns response"),
            0.25,
        ),
        _stamp(
            Ether(src=WORKSTATION_MAC, dst=SERVICE_MAC)
            / IP(src=DOC_WORKSTATION, dst=DOC_SERVICE)
            / TCP(sport=49152, dport=443, flags="S", seq=1000),
            1.0,
        ),
        _stamp(
            Ether(src=SERVICE_MAC, dst=WORKSTATION_MAC)
            / IP(src=DOC_SERVICE, dst=DOC_WORKSTATION)
            / TCP(sport=443, dport=49152, flags="SA", seq=2000, ack=1001),
            1.15,
        ),
        _stamp(
            Ether(src=WORKSTATION_MAC, dst=SERVICE_MAC)
            / IP(src=DOC_WORKSTATION, dst=DOC_SERVICE)
            / TCP(sport=49152, dport=443, flags="A", seq=1001, ack=2001)
            / Raw(load=b"synthetic encrypted application payload"),
            1.4,
        ),
        _stamp(
            Ether(src=SERVICE_MAC, dst=WORKSTATION_MAC)
            / IP(src=DOC_SERVICE, dst=DOC_WORKSTATION)
            / TCP(sport=443, dport=49152, flags="PA", seq=2001, ack=1038)
            / Raw(load=b"synthetic encrypted service payload"),
            1.75,
        ),
        _stamp(
            Ether(src=SENSOR_MAC, dst=GATEWAY_MAC)
            / IP(src=DOC_SENSOR, dst=DOC_GATEWAY)
            / ICMP(type="echo-request")
            / Raw(load=b"synthetic reachability check"),
            2.2,
        ),
        _stamp(
            Ether(src=GATEWAY_MAC, dst=SENSOR_MAC)
            / IP(src=DOC_GATEWAY, dst=DOC_SENSOR)
            / ICMP(type="echo-reply")
            / Raw(load=b"synthetic reachability reply"),
            2.45,
        ),
    ]


def write_synthetic_capture(path: Path = SAMPLE_PCAP_PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(path), build_packets())


def write_backend_sample_response(
    capture_path: Path = SAMPLE_PCAP_PATH,
    response_path: Path = SAMPLE_RESPONSE_PATH,
) -> None:
    if str(PROJECT_ROOT) not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT))

    from backend.app.api.main import app

    client = TestClient(app, raise_server_exceptions=False)
    response = client.post(
        "/upload",
        files={
            "file": (
                "test.pcap",
                capture_path.read_bytes(),
                "application/vnd.tcpdump.pcap",
            )
        },
    )
    response.raise_for_status()

    payload = response.json()
    payload["capture_id"] = None
    for timing_key in ("parse_ms", "analysis_ms", "processing_ms", "upload_ms", "total_ms"):
        payload["processing"][timing_key] = 0

    response_path.parent.mkdir(parents=True, exist_ok=True)
    response_path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def main() -> None:
    write_synthetic_capture()
    write_backend_sample_response()


if __name__ == "__main__":
    main()
