from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import tempfile
from threading import Event

import pytest
from fastapi.testclient import TestClient
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import PcapNgWriter, rdpcap, wrpcap

from backend.app.api import main as main_module
from backend.app.api import upload as upload_module
from backend.app.api.main import app
from backend.app.models.timeline_event import TimelineEvent
from backend.app.storage.capture_store import CAPTURE_STORE

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SAMPLE_PCAP = PROJECT_ROOT / "sample_pcaps" / "test.pcap"
EXPECTED_RESPONSE_KEYS = {
    "capture_id",
    "filename",
    "analysis",
    "capture_summary",
    "devices",
    "conversations",
    "story",
    "timeline",
    "processing",
}


@pytest.fixture(autouse=True)
def reset_capture_store():
    CAPTURE_STORE.clear()
    yield
    CAPTURE_STORE.clear()


@pytest.fixture
def client() -> TestClient:
    return TestClient(app, raise_server_exceptions=False)


def test_upload_valid_pcap_preserves_response_structure(
    client: TestClient,
) -> None:
    response = client.post(
        "/upload",
        files={
            "file": (
                "sample.pcap",
                SAMPLE_PCAP.read_bytes(),
                "application/vnd.tcpdump.pcap",
            )
        },
    )

    assert response.status_code == 200
    payload = response.json()
    assert set(payload) == EXPECTED_RESPONSE_KEYS
    assert re.fullmatch(r"[A-Za-z0-9_-]{32}", payload["capture_id"])
    assert payload["filename"] == "sample.pcap"
    assert payload["analysis"]["total_packets"] > 0
    assert payload["processing"] == {
        "is_partial": False,
        "limit_reason": None,
        "frames_processed": 8,
        "supported_ipv4_packets": 8,
        "unsupported_frames": 0,
        "max_frames": 25_000,
        "max_seconds": 15,
    }


def test_upload_accepts_pcapng(
    client: TestClient,
    tmp_path: Path,
) -> None:
    source_packets = rdpcap(str(SAMPLE_PCAP))
    pcapng_path = tmp_path / "sample.pcapng"

    writer = PcapNgWriter(str(pcapng_path))
    try:
        for packet in source_packets:
            writer.write(packet)
    finally:
        writer.close()

    response = client.post(
        "/upload",
        files={
            "file": (
                "sample.pcapng",
                pcapng_path.read_bytes(),
                "application/octet-stream",
            )
        },
    )

    assert response.status_code == 200
    assert response.json()["analysis"]["total_packets"] > 0


def test_upload_rejects_invalid_extension(
    client: TestClient,
) -> None:
    response = client.post(
        "/upload",
        files={
            "file": (
                "sample.txt",
                SAMPLE_PCAP.read_bytes(),
                "text/plain",
            )
        },
    )

    assert response.status_code == 400
    assert response.json()["detail"] == (
        "Unsupported file type. Upload a .pcap or .pcapng file."
    )


def test_upload_rejects_corrupted_capture(
    client: TestClient,
) -> None:
    response = client.post(
        "/upload",
        files={
            "file": (
                "broken.pcap",
                b"not a capture file",
                "application/octet-stream",
            )
        },
    )

    assert response.status_code == 422
    assert response.json()["detail"] == (
        "Capture file is corrupted or unreadable."
    )


def test_upload_rejects_empty_capture(
    client: TestClient,
) -> None:
    response = client.post(
        "/upload",
        files={
            "file": (
                "empty.pcap",
                b"",
                "application/octet-stream",
            )
        },
    )

    assert response.status_code == 422
    assert response.json()["detail"] == "Capture file is empty."


def test_temporary_file_is_removed_after_parse_failure(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    created_paths: list[Path] = []
    real_named_temporary_file = tempfile.NamedTemporaryFile

    def tracked_named_temporary_file(*args, **kwargs):
        kwargs["dir"] = tmp_path
        temp_file = real_named_temporary_file(*args, **kwargs)
        created_paths.append(Path(temp_file.name))
        return temp_file

    monkeypatch.setattr(
        upload_module.tempfile,
        "NamedTemporaryFile",
        tracked_named_temporary_file,
    )

    response = client.post(
        "/upload",
        files={
            "file": (
                "broken.pcap",
                b"not a capture file",
                "application/octet-stream",
            )
        },
    )

    assert response.status_code == 422
    assert len(created_paths) == 1
    assert not created_paths[0].exists()


def test_internal_parser_failure_returns_controlled_error(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_parser(*_args, **_kwargs):
        raise RuntimeError("private parser detail")

    monkeypatch.setattr(upload_module, "parse_capture", fail_parser)

    response = client.post(
        "/upload",
        files={
            "file": (
                "sample.pcap",
                SAMPLE_PCAP.read_bytes(),
                "application/vnd.tcpdump.pcap",
            )
        },
    )

    assert response.status_code == 500
    assert response.json()["detail"] == (
        "Capture processing failed due to an internal parser error."
    )
    assert "private parser detail" not in response.text


def test_upload_size_limit_is_enforced(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(upload_module, "MAX_UPLOAD_SIZE_BYTES", 10)
    monkeypatch.setattr(upload_module, "MAX_UPLOAD_SIZE_MB", 1)

    response = client.post(
        "/upload",
        files={
            "file": (
                "oversized.pcap",
                b"x" * 11,
                "application/octet-stream",
            )
        },
    )

    assert response.status_code == 413
    assert response.json()["detail"] == (
        "Capture exceeds the 1 MB upload limit."
    )


def test_upload_sanitizes_display_filename(
    client: TestClient,
) -> None:
    response = client.post(
        "/upload",
        files={
            "file": (
                "unsafe<script>.pcap",
                SAMPLE_PCAP.read_bytes(),
                "application/vnd.tcpdump.pcap",
            )
        },
    )

    assert response.status_code == 200
    assert response.json()["filename"] == "unsafe_script_.pcap"


def test_upload_reports_partial_analysis(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(upload_module, "MAX_CAPTURE_FRAMES", 1)

    response = client.post(
        "/upload",
        files={
            "file": (
                "sample.pcap",
                SAMPLE_PCAP.read_bytes(),
                "application/vnd.tcpdump.pcap",
            )
        },
    )

    assert response.status_code == 200
    processing = response.json()["processing"]
    assert processing["is_partial"] is True
    assert processing["limit_reason"] == "frame_limit"
    assert processing["frames_processed"] == 1
    assert processing["supported_ipv4_packets"] == 1


def test_captures_are_isolated_by_capture_id(
    client: TestClient,
    tmp_path: Path,
) -> None:
    first_response = client.post(
        "/upload",
        files={
            "file": (
                "first.pcap",
                SAMPLE_PCAP.read_bytes(),
                "application/vnd.tcpdump.pcap",
            )
        },
    )

    second_path = tmp_path / "second.pcap"
    wrpcap(
        str(second_path),
        [
            Ether()
            / IP(src="198.18.0.1", dst="198.18.0.2")
            / UDP(sport=44444, dport=9999)
        ],
    )
    second_response = client.post(
        "/upload",
        files={
            "file": (
                "second.pcap",
                second_path.read_bytes(),
                "application/vnd.tcpdump.pcap",
            )
        },
    )

    assert first_response.status_code == 200
    assert second_response.status_code == 200

    first_id = first_response.json()["capture_id"]
    second_id = second_response.json()["capture_id"]
    assert first_id != second_id

    first_devices = client.get(
        f"/captures/{first_id}/devices"
    )
    second_devices = client.get(
        f"/captures/{second_id}/devices"
    )

    assert first_devices.status_code == 200
    assert second_devices.status_code == 200

    first_ips = {
        device["ip_address"]
        for device in first_devices.json()
    }
    second_ips = {
        device["ip_address"]
        for device in second_devices.json()
    }

    assert "192.0.2.10" in first_ips
    assert "198.18.0.1" not in first_ips
    assert second_ips == {"198.18.0.1", "198.18.0.2"}


def test_unknown_capture_id_returns_not_found(
    client: TestClient,
) -> None:
    response = client.get(
        "/captures/unknown-capture/devices"
    )

    assert response.status_code == 404
    assert response.json()["detail"] == (
        "Capture not found or expired."
    )


def test_legacy_shared_capture_endpoint_is_removed(
    client: TestClient,
) -> None:
    response = client.get("/devices")
    assert response.status_code == 404


def test_request_content_length_is_rejected_before_multipart_parsing(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        main_module,
        "MAX_UPLOAD_REQUEST_SIZE_BYTES",
        100,
    )

    response = client.post(
        "/upload",
        content=b"not multipart",
        headers={
            "Content-Type": "application/octet-stream",
            "Content-Length": "101",
        },
    )

    assert response.status_code == 413
    assert response.json()["detail"] == (
        "Capture exceeds the 50 MB upload limit."
    )


def test_capture_header_must_match_extension(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_if_parser_runs(*_args, **_kwargs):
        raise AssertionError("Parser should not run for a mismatched header.")

    monkeypatch.setattr(
        upload_module,
        "parse_capture",
        fail_if_parser_runs,
    )

    response = client.post(
        "/upload",
        files={
            "file": (
                "mismatched.pcapng",
                SAMPLE_PCAP.read_bytes(),
                "application/octet-stream",
            )
        },
    )

    assert response.status_code == 422
    assert response.json()["detail"] == (
        "Capture file is corrupted or unreadable."
    )


def test_capture_header_rejects_truncated_file(
    client: TestClient,
) -> None:
    response = client.post(
        "/upload",
        files={
            "file": (
                "truncated.pcap",
                b"\xd4\xc3\xb2",
                "application/octet-stream",
            )
        },
    )

    assert response.status_code == 422
    assert response.json()["detail"] == (
        "Capture file is corrupted or unreadable."
    )


def test_busy_analysis_returns_service_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    processing_started = Event()
    release_processing = Event()
    original_process_capture = upload_module._process_capture

    def blocked_process_capture(temp_path: Path):
        processing_started.set()

        if not release_processing.wait(timeout=5):
            raise RuntimeError("Timed out waiting to release test analysis.")

        return original_process_capture(temp_path)

    monkeypatch.setattr(
        upload_module,
        "_process_capture",
        blocked_process_capture,
    )

    first_client = TestClient(app, raise_server_exceptions=False)
    second_client = TestClient(app, raise_server_exceptions=False)
    upload_files = {
        "file": (
            "sample.pcap",
            SAMPLE_PCAP.read_bytes(),
            "application/vnd.tcpdump.pcap",
        )
    }

    with ThreadPoolExecutor(max_workers=1) as executor:
        first_request = executor.submit(
            first_client.post,
            "/upload",
            files=upload_files,
        )

        assert processing_started.wait(timeout=2)

        try:
            second_response = second_client.post(
                "/upload",
                files=upload_files,
            )
        finally:
            release_processing.set()

        first_response = first_request.result(timeout=5)

    assert first_response.status_code == 200
    assert second_response.status_code == 503
    assert second_response.headers["retry-after"] == "1"
    assert second_response.json()["detail"] == (
        "Capture analysis capacity is currently full. "
        "Try again shortly."
    )


def test_large_timeline_response_is_gzip_compressed(
    client: TestClient,
) -> None:
    capture_id = CAPTURE_STORE.create(
        {
            "timeline": [
                TimelineEvent(
                    timestamp=1_700_000_000 + index / 1000,
                    source_ip="192.0.2.10",
                    destination_ip="198.51.100.20",
                    protocol="HTTPS",
                )
                for index in range(500)
            ]
        }
    )

    response = client.get(
        f"/captures/{capture_id}/timeline",
        headers={"Accept-Encoding": "gzip"},
    )

    assert response.status_code == 200
    assert response.headers["content-encoding"] == "gzip"
    assert "Accept-Encoding" in response.headers["vary"]
    assert len(response.json()) == 500
