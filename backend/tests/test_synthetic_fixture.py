import json
import subprocess
from pathlib import Path

from fastapi.testclient import TestClient

from backend.app.api.main import app
from backend.app.parser.pcap_parser import parse_pcap
from backend.app.storage.capture_store import CAPTURE_STORE
from backend.tests.fixtures.generate_synthetic_capture import SAMPLE_FILENAME

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SYNTHETIC_PCAP = PROJECT_ROOT / "sample_pcaps" / SAMPLE_FILENAME
SAMPLE_RESPONSE = (
    PROJECT_ROOT / "frontend" / "public" / "demo_capture_response.json"
)
DOCUMENTATION_PREFIXES = ("192.0.2.", "198.51.100.", "203.0.113.")
ALLOWED_NON_DOCUMENTATION_ADDRESSES = {"239.255.255.250"}
EXPECTED_PROTOCOLS = {
    "ARP",
    "DNS",
    "HTTP",
    "ICMP",
    "QUIC-associated",
    "SIP",
    "SSDP",
    "SSH-associated",
    "TLS/HTTPS-associated",
}
EXPECTED_RESPONSE_KEYS = {
    "capture_id",
    "filename",
    "analysis",
    "capture_summary",
    "reconstruction",
    "events",
    "devices",
    "conversations",
    "story",
    "timeline",
    "processing",
}


def _is_safe_demo_address(value: str) -> bool:
    return value.startswith(DOCUMENTATION_PREFIXES) or value in (
        ALLOWED_NON_DOCUMENTATION_ADDRESSES
    )


def _hydrate_full_response(client: TestClient, payload: dict) -> dict:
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
    return payload


def test_synthetic_sample_capture_parses_successfully() -> None:
    packets = parse_pcap(str(SYNTHETIC_PCAP))

    assert len(packets) == 48
    assert {packet.protocol for packet in packets} == EXPECTED_PROTOCOLS
    assert min(packet.timestamp for packet in packets) == 1_767_225_600.0
    assert max(packet.timestamp for packet in packets) == 1_767_225_616.38

    for packet in packets:
        assert _is_safe_demo_address(packet.source_ip)
        assert _is_safe_demo_address(packet.destination_ip)


def test_public_sample_response_matches_backend_contract() -> None:
    CAPTURE_STORE.clear()
    client = TestClient(app, raise_server_exceptions=False)

    response = client.post(
        "/upload",
        files={
            "file": (
                SAMPLE_FILENAME,
                SYNTHETIC_PCAP.read_bytes(),
                "application/vnd.tcpdump.pcap",
            )
        },
    )

    assert response.status_code == 200
    generated_payload = _hydrate_full_response(client, response.json())
    fixture_payload = json.loads(SAMPLE_RESPONSE.read_text(encoding="utf-8"))

    assert set(fixture_payload) == EXPECTED_RESPONSE_KEYS
    assert fixture_payload["capture_id"] is None
    assert isinstance(generated_payload["capture_id"], str)

    generated_payload["capture_id"] = None

    for timing_key in (
        "parse_ms",
        "analysis_ms",
        "processing_ms",
        "upload_ms",
        "total_ms",
    ):
        generated_payload["processing"][timing_key] = 0

    assert fixture_payload == generated_payload
    CAPTURE_STORE.clear()


def test_public_sample_is_small_complete_and_feature_rich() -> None:
    payload = json.loads(SAMPLE_RESPONSE.read_text(encoding="utf-8"))

    assert SYNTHETIC_PCAP.stat().st_size < 200_000
    assert SAMPLE_RESPONSE.stat().st_size < 250_000
    assert payload["filename"] == SAMPLE_FILENAME
    assert payload["capture_id"] is None
    assert payload["analysis"]["total_packets"] == 48
    assert payload["capture_summary"]["capture_duration"] == 16.38
    assert set(payload["analysis"]["protocol_distribution"]) == EXPECTED_PROTOCOLS
    assert len(payload["devices"]) == 9
    assert len(payload["conversations"]) == 12
    assert len(payload["timeline"]) == 48
    assert len(payload["events"]) == 32

    reconstruction = payload["reconstruction"]
    assert reconstruction["higher_level_event_count"] == 20
    assert reconstruction["higher_level_linked_packets"] == 39
    assert reconstruction["higher_level_evidence_coverage_percent"] == 81.25

    event_types = {event["event_type"] for event in payload["events"]}
    assert {
        "dns_transaction_matched",
        "http_transaction_matched",
        "icmp_echo_matched",
        "sip_call_observed",
        "sip_dtmf_relay",
        "tcp_connection_established",
        "tcp_connection_closed",
        "tcp_connection_reset",
    }.issubset(event_types)
    assert [
        event["attributes"]["signal"]
        for event in payload["events"]
        if event["event_type"] == "sip_dtmf_relay"
    ] == ["5"]


def test_audit_identifiers_are_absent_from_working_tree() -> None:
    markers = [
        ":".join(["00", "0c", "29", "e9", "c6", "8f"]),
        ".".join(["192", "168", "19", "129"]),
        ".".join(["192", "168", "19", "2"]),
        ".".join(["142", "251", "150", "119"]),
        ".".join(["172", "217", "24", "131"]),
        ".".join(["20", "207", "73", "82"]),
        "mobile.events.data." + "microsoft.com",
    ]
    try:
        git_result = subprocess.run(
            ["git", "ls-files", "-z", "--cached"],
            cwd=PROJECT_ROOT,
            check=False,
            capture_output=True,
        )
    except FileNotFoundError:
        git_result = None

    if git_result is not None and git_result.returncode == 0:
        candidate_paths = [
            PROJECT_ROOT / relative_path.decode("utf-8")
            for relative_path in git_result.stdout.split(b"\0")
            if relative_path
        ]
    else:
        excluded_parts = {
            ".git",
            ".mypy_cache",
            ".pytest_cache",
            ".ruff_cache",
            ".venv",
            "__pycache__",
            "dist",
            "node_modules",
        }
        candidate_paths = [
            path
            for path in PROJECT_ROOT.rglob("*")
            if path.is_file()
            and not excluded_parts.intersection(
                path.relative_to(PROJECT_ROOT).parts
            )
        ]

    for path in candidate_paths:
        if not path.is_file():
            continue
        contents = path.read_bytes().lower()

        for marker in markers:
            assert marker.encode("utf-8").lower() not in contents, (
                f"Audit marker leaked in {path.relative_to(PROJECT_ROOT)}"
            )
