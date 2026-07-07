from __future__ import annotations

import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient
from scapy.config import conf

conf.ipv6_enabled = False

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

PROJECT_ROOT = Path(__file__).resolve().parents[3]
SAMPLE_FILENAME = "packetlens-demo.pcap"
SAMPLE_PCAP_PATH = PROJECT_ROOT / "sample_pcaps" / SAMPLE_FILENAME
SAMPLE_RESPONSE_PATH = (
    PROJECT_ROOT / "frontend" / "public" / "demo_capture_response.json"
)
BASE_TIMESTAMP = 1_767_225_600.0  # 2026-01-01T00:00:00Z

CLIENT = "192.0.2.10"
GATEWAY = "192.0.2.1"
DNS_SERVER = "192.0.2.53"
HTTP_SERVER = "198.51.100.80"
SIP_SERVER = "198.51.100.60"
TLS_SERVER = "203.0.113.44"
SSH_SERVER = "203.0.113.90"
MONITOR = "192.0.2.20"
MULTICAST = "239.255.255.250"

MAC = {
    CLIENT: "02:00:00:00:00:10",
    GATEWAY: "02:00:00:00:00:01",
    DNS_SERVER: "02:00:00:00:00:53",
    HTTP_SERVER: "02:00:00:00:00:80",
    SIP_SERVER: "02:00:00:00:00:60",
    TLS_SERVER: "02:00:00:00:00:44",
    SSH_SERVER: "02:00:00:00:00:90",
    MONITOR: "02:00:00:00:00:20",
}
MULTICAST_MAC = "01:00:5e:7f:ff:fa"




def _dns_name(name: str) -> bytes:
    labels = name.rstrip(".").split(".")
    return b"".join(bytes([len(label)]) + label.encode("ascii") for label in labels) + b"\x00"


def _dns_query_payload(transaction_id: int, name: str, qtype: int) -> bytes:
    header = (
        transaction_id.to_bytes(2, "big")
        + (0x0100).to_bytes(2, "big")
        + (1).to_bytes(2, "big")
        + (0).to_bytes(2, "big")
        + (0).to_bytes(2, "big")
        + (0).to_bytes(2, "big")
    )
    return header + _dns_name(name) + qtype.to_bytes(2, "big") + (1).to_bytes(2, "big")


def _dns_response_payload(
    transaction_id: int,
    name: str,
    qtype: int,
    *,
    rcode: int = 0,
    answer_ipv4: str | None = None,
) -> bytes:
    answer_count = 1 if answer_ipv4 else 0
    flags = 0x8580 | (rcode & 0x0F)
    header = (
        transaction_id.to_bytes(2, "big")
        + flags.to_bytes(2, "big")
        + (1).to_bytes(2, "big")
        + answer_count.to_bytes(2, "big")
        + (0).to_bytes(2, "big")
        + (0).to_bytes(2, "big")
    )
    question = _dns_name(name) + qtype.to_bytes(2, "big") + (1).to_bytes(2, "big")
    if not answer_ipv4:
        return header + question
    rdata = bytes(int(part) for part in answer_ipv4.split("."))
    answer = (
        b"\xc0\x0c"
        + (1).to_bytes(2, "big")
        + (1).to_bytes(2, "big")
        + (60).to_bytes(4, "big")
        + len(rdata).to_bytes(2, "big")
        + rdata
    )
    return header + question + answer


def _stamp(packet, offset: float):
    packet.time = BASE_TIMESTAMP + offset
    return packet


def _ether_ip(source: str, destination: str):
    return Ether(src=MAC[source], dst=MAC[destination]) / IP(
        src=source,
        dst=destination,
    )


def _tcp_packet(
    source: str,
    destination: str,
    *,
    sport: int,
    dport: int,
    flags: str,
    seq: int,
    ack: int = 0,
    payload: bytes | None = None,
):
    packet = _ether_ip(source, destination) / TCP(
        sport=sport,
        dport=dport,
        flags=flags,
        seq=seq,
        ack=ack,
        window=64240,
    )
    if payload:
        packet /= Raw(load=payload)
    return packet


def _udp_payload(
    source: str,
    destination: str,
    *,
    sport: int,
    dport: int,
    payload: bytes,
    dst_mac: str | None = None,
):
    packet = Ether(
        src=MAC[source],
        dst=dst_mac or MAC[destination],
    ) / IP(src=source, dst=destination) / UDP(sport=sport, dport=dport)
    return packet / Raw(load=payload)


def _sip_message(
    source: str,
    destination: str,
    payload: str,
    *,
    source_port: int,
    destination_port: int,
):
    return _udp_payload(
        source,
        destination,
        sport=source_port,
        dport=destination_port,
        payload=payload.encode("ascii"),
    )


def build_packets():
    packets = []

    # Local discovery: ARP request and response.
    packets.extend(
        [
            _stamp(
                Ether(src=MAC[CLIENT], dst="ff:ff:ff:ff:ff:ff")
                / ARP(
                    op=1,
                    hwsrc=MAC[CLIENT],
                    psrc=CLIENT,
                    hwdst="00:00:00:00:00:00",
                    pdst=GATEWAY,
                ),
                0.0,
            ),
            _stamp(
                Ether(src=MAC[GATEWAY], dst=MAC[CLIENT])
                / ARP(
                    op=2,
                    hwsrc=MAC[GATEWAY],
                    psrc=GATEWAY,
                    hwdst=MAC[CLIENT],
                    pdst=CLIENT,
                ),
                0.12,
            ),
        ]
    )

    # Confirmed DNS A transaction.
    dns_query = _udp_payload(
        CLIENT,
        DNS_SERVER,
        sport=53000,
        dport=53,
        payload=_dns_query_payload(0x1201, "demo.packetlens.test", 1),
    )
    dns_response = _udp_payload(
        DNS_SERVER,
        CLIENT,
        sport=53,
        dport=53000,
        payload=_dns_response_payload(
            0x1201,
            "demo.packetlens.test",
            1,
            answer_ipv4=HTTP_SERVER,
        ),
    )
    packets.extend([_stamp(dns_query, 0.55), _stamp(dns_response, 0.72)])

    # Complete TCP + HTTP request/response + graceful close.
    http_sport = 49152
    client_seq = 1000
    server_seq = 5000
    request = (
        b"GET /demo HTTP/1.1\r\n"
        b"Host: demo.packetlens.test\r\n"
        b"User-Agent: PacketLens-Synthetic/2.0\r\n"
        b"Connection: close\r\n\r\n"
    )
    body = b'{"status":"ok","source":"packetlens-demo"}'
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: PacketLens-Demo\r\n"
        b"Content-Type: application/json\r\n"
        + f"Content-Length: {len(body)}\r\n".encode("ascii")
        + b"Connection: close\r\n\r\n"
        + body
    )
    packets.extend(
        [
            _stamp(
                _tcp_packet(
                    CLIENT,
                    HTTP_SERVER,
                    sport=http_sport,
                    dport=80,
                    flags="S",
                    seq=client_seq,
                ),
                1.10,
            ),
            _stamp(
                _tcp_packet(
                    HTTP_SERVER,
                    CLIENT,
                    sport=80,
                    dport=http_sport,
                    flags="SA",
                    seq=server_seq,
                    ack=client_seq + 1,
                ),
                1.24,
            ),
            _stamp(
                _tcp_packet(
                    CLIENT,
                    HTTP_SERVER,
                    sport=http_sport,
                    dport=80,
                    flags="A",
                    seq=client_seq + 1,
                    ack=server_seq + 1,
                ),
                1.35,
            ),
            _stamp(
                _tcp_packet(
                    CLIENT,
                    HTTP_SERVER,
                    sport=http_sport,
                    dport=80,
                    flags="PA",
                    seq=client_seq + 1,
                    ack=server_seq + 1,
                    payload=request,
                ),
                1.62,
            ),
            _stamp(
                _tcp_packet(
                    HTTP_SERVER,
                    CLIENT,
                    sport=80,
                    dport=http_sport,
                    flags="PA",
                    seq=server_seq + 1,
                    ack=client_seq + 1 + len(request),
                    payload=response,
                ),
                1.94,
            ),
            _stamp(
                _tcp_packet(
                    CLIENT,
                    HTTP_SERVER,
                    sport=http_sport,
                    dport=80,
                    flags="A",
                    seq=client_seq + 1 + len(request),
                    ack=server_seq + 1 + len(response),
                ),
                2.05,
            ),
            _stamp(
                _tcp_packet(
                    CLIENT,
                    HTTP_SERVER,
                    sport=http_sport,
                    dport=80,
                    flags="FA",
                    seq=client_seq + 1 + len(request),
                    ack=server_seq + 1 + len(response),
                ),
                2.28,
            ),
            _stamp(
                _tcp_packet(
                    HTTP_SERVER,
                    CLIENT,
                    sport=80,
                    dport=http_sport,
                    flags="A",
                    seq=server_seq + 1 + len(response),
                    ack=client_seq + 2 + len(request),
                ),
                2.39,
            ),
            _stamp(
                _tcp_packet(
                    HTTP_SERVER,
                    CLIENT,
                    sport=80,
                    dport=http_sport,
                    flags="FA",
                    seq=server_seq + 1 + len(response),
                    ack=client_seq + 2 + len(request),
                ),
                2.55,
            ),
            _stamp(
                _tcp_packet(
                    CLIENT,
                    HTTP_SERVER,
                    sport=http_sport,
                    dport=80,
                    flags="A",
                    seq=client_seq + 2 + len(request),
                    ack=server_seq + 2 + len(response),
                ),
                2.66,
            ),
        ]
    )

    # Confirmed DNS AAAA transaction with no answers.
    dns6_query = _udp_payload(
        CLIENT,
        DNS_SERVER,
        sport=53001,
        dport=53,
        payload=_dns_query_payload(0x1202, "ipv6.packetlens.test", 28),
    )
    dns6_response = _udp_payload(
        DNS_SERVER,
        CLIENT,
        sport=53,
        dport=53001,
        payload=_dns_response_payload(
            0x1202,
            "ipv6.packetlens.test",
            28,
        ),
    )
    packets.extend([_stamp(dns6_query, 3.10), _stamp(dns6_response, 3.26)])

    # TLS/HTTPS-associated TCP session with captured payload and a reset.
    tls_sport = 51000
    tls_cseq = 9000
    tls_sseq = 15000
    client_hello = b"\x16\x03\x01\x00\x10packetlens-demo"
    server_data = b"\x16\x03\x03\x00\x0csynthetic-tls"
    packets.extend(
        [
            _stamp(
                _tcp_packet(
                    CLIENT,
                    TLS_SERVER,
                    sport=tls_sport,
                    dport=443,
                    flags="S",
                    seq=tls_cseq,
                ),
                3.75,
            ),
            _stamp(
                _tcp_packet(
                    TLS_SERVER,
                    CLIENT,
                    sport=443,
                    dport=tls_sport,
                    flags="SA",
                    seq=tls_sseq,
                    ack=tls_cseq + 1,
                ),
                3.90,
            ),
            _stamp(
                _tcp_packet(
                    CLIENT,
                    TLS_SERVER,
                    sport=tls_sport,
                    dport=443,
                    flags="A",
                    seq=tls_cseq + 1,
                    ack=tls_sseq + 1,
                ),
                4.02,
            ),
            _stamp(
                _tcp_packet(
                    CLIENT,
                    TLS_SERVER,
                    sport=tls_sport,
                    dport=443,
                    flags="PA",
                    seq=tls_cseq + 1,
                    ack=tls_sseq + 1,
                    payload=client_hello,
                ),
                4.24,
            ),
            _stamp(
                _tcp_packet(
                    TLS_SERVER,
                    CLIENT,
                    sport=443,
                    dport=tls_sport,
                    flags="PA",
                    seq=tls_sseq + 1,
                    ack=tls_cseq + 1 + len(client_hello),
                    payload=server_data,
                ),
                4.48,
            ),
            _stamp(
                _tcp_packet(
                    TLS_SERVER,
                    CLIENT,
                    sport=443,
                    dport=tls_sport,
                    flags="RA",
                    seq=tls_sseq + 1 + len(server_data),
                    ack=tls_cseq + 1 + len(client_hello),
                ),
                4.72,
            ),
        ]
    )

    # ICMP request/reply pairs.
    packets.extend(
        [
            _stamp(
                _ether_ip(CLIENT, GATEWAY)
                / ICMP(type="echo-request", id=0x2201, seq=1)
                / Raw(load=b"packetlens reachability 1"),
                5.20,
            ),
            _stamp(
                _ether_ip(GATEWAY, CLIENT)
                / ICMP(type="echo-reply", id=0x2201, seq=1)
                / Raw(load=b"packetlens reachability 1"),
                5.34,
            ),
            _stamp(
                _ether_ip(MONITOR, CLIENT)
                / ICMP(type="echo-request", id=0x2202, seq=7)
                / Raw(load=b"packetlens monitor check"),
                5.72,
            ),
            _stamp(
                _ether_ip(CLIENT, MONITOR)
                / ICMP(type="echo-reply", id=0x2202, seq=7)
                / Raw(load=b"packetlens monitor check"),
                5.86,
            ),
        ]
    )

    # SSDP discovery request.
    ssdp = (
        b"M-SEARCH * HTTP/1.1\r\n"
        b"HOST: 239.255.255.250:1900\r\n"
        b'MAN: "ssdp:discover"\r\n'
        b"MX: 1\r\n"
        b"ST: ssdp:all\r\n\r\n"
    )
    packets.append(
        _stamp(
            _udp_payload(
                CLIENT,
                MULTICAST,
                sport=54321,
                dport=1900,
                payload=ssdp,
                dst_mac=MULTICAST_MAC,
            ),
            6.30,
        )
    )

    # QUIC-associated background burst.
    for index, offset in enumerate((6.85, 7.05, 7.28, 7.52, 7.80, 8.05)):
        if index % 2 == 0:
            source, destination, sport, dport = CLIENT, TLS_SERVER, 55000, 443
        else:
            source, destination, sport, dport = TLS_SERVER, CLIENT, 443, 55000
        packets.append(
            _stamp(
                _udp_payload(
                    source,
                    destination,
                    sport=sport,
                    dport=dport,
                    payload=(b"synthetic-quic-datagram-" + bytes([index])),
                ),
                offset,
            )
        )

    # SIP call setup, one INFO DTMF relay, and normal BYE termination.
    call_id = "packetlens-demo-call@example.test"
    branch = "z9hG4bK-packetlens-demo"
    from_header = '<sip:analyst@packetlens.test>;tag=client-demo'
    to_header = '<sip:service@packetlens.test>;tag=server-demo'
    invite = (
        "INVITE sip:service@packetlens.test SIP/2.0\r\n"
        f"Via: SIP/2.0/UDP {CLIENT}:5062;branch={branch}-invite\r\n"
        f"From: {from_header}\r\n"
        "To: <sip:service@packetlens.test>\r\n"
        f"Call-ID: {call_id}\r\n"
        "CSeq: 1 INVITE\r\n"
        "User-Agent: PacketLens-Synthetic/2.0\r\n"
        "Content-Length: 0\r\n\r\n"
    )
    trying = (
        "SIP/2.0 100 Trying\r\n"
        f"Via: SIP/2.0/UDP {CLIENT}:5062;branch={branch}-invite\r\n"
        f"From: {from_header}\r\n"
        f"To: {to_header}\r\n"
        f"Call-ID: {call_id}\r\n"
        "CSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
    )
    ringing = trying.replace("100 Trying", "180 Ringing")
    invite_ok = trying.replace("100 Trying", "200 OK")
    ack = (
        "ACK sip:service@packetlens.test SIP/2.0\r\n"
        f"Via: SIP/2.0/UDP {CLIENT}:5062;branch={branch}-ack\r\n"
        f"From: {from_header}\r\n"
        f"To: {to_header}\r\n"
        f"Call-ID: {call_id}\r\n"
        "CSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n"
    )
    dtmf_body = "Signal=5\r\nDuration=160\r\n"
    info = (
        "INFO sip:service@packetlens.test SIP/2.0\r\n"
        f"Via: SIP/2.0/UDP {CLIENT}:5062;branch={branch}-info\r\n"
        f"From: {from_header}\r\n"
        f"To: {to_header}\r\n"
        f"Call-ID: {call_id}\r\n"
        "CSeq: 2 INFO\r\n"
        "Content-Type: application/dtmf-relay\r\n"
        f"Content-Length: {len(dtmf_body.encode('ascii'))}\r\n\r\n"
        f"{dtmf_body}"
    )
    info_ok = (
        "SIP/2.0 200 OK\r\n"
        f"Via: SIP/2.0/UDP {CLIENT}:5062;branch={branch}-info\r\n"
        f"From: {from_header}\r\n"
        f"To: {to_header}\r\n"
        f"Call-ID: {call_id}\r\n"
        "CSeq: 2 INFO\r\nContent-Length: 0\r\n\r\n"
    )
    bye = (
        "BYE sip:service@packetlens.test SIP/2.0\r\n"
        f"Via: SIP/2.0/UDP {CLIENT}:5062;branch={branch}-bye\r\n"
        f"From: {from_header}\r\n"
        f"To: {to_header}\r\n"
        f"Call-ID: {call_id}\r\n"
        "CSeq: 3 BYE\r\nContent-Length: 0\r\n\r\n"
    )
    bye_ok = info_ok.replace("CSeq: 2 INFO", "CSeq: 3 BYE").replace(
        f"branch={branch}-info", f"branch={branch}-bye"
    )
    sip_messages = [
        (CLIENT, SIP_SERVER, invite, 8.60),
        (SIP_SERVER, CLIENT, trying, 8.74),
        (SIP_SERVER, CLIENT, ringing, 8.96),
        (SIP_SERVER, CLIENT, invite_ok, 9.24),
        (CLIENT, SIP_SERVER, ack, 9.38),
        (CLIENT, SIP_SERVER, info, 9.92),
        (SIP_SERVER, CLIENT, info_ok, 10.08),
        (CLIENT, SIP_SERVER, bye, 11.05),
        (SIP_SERVER, CLIENT, bye_ok, 11.22),
    ]
    for source, destination, message, offset in sip_messages:
        packets.append(
            _stamp(
                _sip_message(
                    source,
                    destination,
                    message,
                    source_port=5062 if source == CLIENT else 5060,
                    destination_port=5060 if destination == SIP_SERVER else 5062,
                ),
                offset,
            )
        )

    # Incomplete SSH-associated connection attempt with one retransmitted SYN.
    packets.extend(
        [
            _stamp(
                _tcp_packet(
                    CLIENT,
                    SSH_SERVER,
                    sport=52022,
                    dport=22,
                    flags="S",
                    seq=30000,
                ),
                12.20,
            ),
            _stamp(
                _tcp_packet(
                    CLIENT,
                    SSH_SERVER,
                    sport=52022,
                    dport=22,
                    flags="S",
                    seq=30000,
                ),
                12.85,
            ),
        ]
    )

    # NXDOMAIN DNS transaction.
    nx_query = _udp_payload(
        CLIENT,
        DNS_SERVER,
        sport=53002,
        dport=53,
        payload=_dns_query_payload(0x1203, "missing.packetlens.test", 1),
    )
    nx_response = _udp_payload(
        DNS_SERVER,
        CLIENT,
        sport=53,
        dport=53002,
        payload=_dns_response_payload(
            0x1203,
            "missing.packetlens.test",
            1,
            rcode=3,
        ),
    )
    packets.extend([_stamp(nx_query, 14.20), _stamp(nx_response, 14.42)])

    # Final reachability check to make the replay end visibly.
    packets.extend(
        [
            _stamp(
                _ether_ip(CLIENT, GATEWAY)
                / ICMP(type="echo-request", id=0x2203, seq=2)
                / Raw(load=b"packetlens final check"),
                16.20,
            ),
            _stamp(
                _ether_ip(GATEWAY, CLIENT)
                / ICMP(type="echo-reply", id=0x2203, seq=2)
                / Raw(load=b"packetlens final check"),
                16.38,
            ),
        ]
    )

    return packets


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
    from backend.app.storage.capture_store import CAPTURE_STORE

    CAPTURE_STORE.clear()
    client = TestClient(app, raise_server_exceptions=False)
    response = client.post(
        "/upload",
        files={
            "file": (
                SAMPLE_FILENAME,
                capture_path.read_bytes(),
                "application/vnd.tcpdump.pcap",
            )
        },
    )
    response.raise_for_status()

    payload = response.json()
    capture_id = payload["capture_id"]

    payload["devices"] = client.get(
        f"/captures/{capture_id}/devices"
    ).json()
    payload["conversations"] = client.get(
        f"/captures/{capture_id}/conversations"
    ).json()
    payload["reconstruction"] = client.get(
        f"/captures/{capture_id}/reconstruction"
    ).json()
    payload["events"] = client.get(
        f"/captures/{capture_id}/events"
    ).json()
    payload["story"] = client.get(
        f"/captures/{capture_id}/story"
    ).json()
    payload["timeline"] = client.get(
        f"/captures/{capture_id}/timeline"
    ).json()
    payload["capture_id"] = None

    for timing_key in (
        "parse_ms",
        "analysis_ms",
        "processing_ms",
        "upload_ms",
        "total_ms",
    ):
        payload["processing"][timing_key] = 0

    response_path.parent.mkdir(parents=True, exist_ok=True)
    response_path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    CAPTURE_STORE.clear()


def main() -> None:
    write_synthetic_capture()
    write_backend_sample_response()


if __name__ == "__main__":
    main()
