import json
import subprocess
from pathlib import Path

from fastapi.testclient import TestClient

from backend.app.api.main import app
from backend.app.parser.pcap_parser import parse_pcap
from backend.app.storage.capture_store import CAPTURE_STORE

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SYNTHETIC_PCAP = PROJECT_ROOT / "sample_pcaps" / "test.pcap"
SAMPLE_RESPONSE = (
    PROJECT_ROOT / "frontend" / "public" / "test_upload_response.json"
)
DOCUMENTATION_PREFIXES = ("192.0.2.", "198.51.100.", "203.0.113.")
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


def test_synthetic_sample_capture_parses_successfully() -> None:
    packets = parse_pcap(str(SYNTHETIC_PCAP))

    assert len(packets) == 8
    assert {packet.protocol for packet in packets} == {
        "DNS-associated",
        "TLS/HTTPS-associated",
        "ICMP",
    }
    assert min(packet.timestamp for packet in packets) == 946684800.0

    for packet in packets:
        assert packet.source_ip.startswith(DOCUMENTATION_PREFIXES)
        assert packet.destination_ip.startswith(DOCUMENTATION_PREFIXES)


def test_public_sample_response_matches_backend_contract() -> None:
    CAPTURE_STORE.clear()
    client = TestClient(app, raise_server_exceptions=False)

    response = client.post(
        "/upload",
        files={
            "file": (
                "test.pcap",
                SYNTHETIC_PCAP.read_bytes(),
                "application/vnd.tcpdump.pcap",
            )
        },
    )

    CAPTURE_STORE.clear()

    assert response.status_code == 200
    generated_payload = response.json()
    fixture_payload = json.loads(SAMPLE_RESPONSE.read_text(encoding="utf-8"))

    assert set(fixture_payload) == EXPECTED_RESPONSE_KEYS
    assert fixture_payload["capture_id"] is None
    assert isinstance(generated_payload["capture_id"], str)

    generated_payload["capture_id"] = None

    for timing_key in ("parse_ms", "analysis_ms", "processing_ms", "upload_ms", "total_ms"):
        generated_payload["processing"][timing_key] = 0

    assert fixture_payload == generated_payload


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
