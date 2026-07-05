from pathlib import Path
import tempfile

import pytest
from fastapi.testclient import TestClient
from scapy.utils import PcapNgWriter, rdpcap

from backend.app.api import upload as upload_module
from backend.app.api.main import app

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SAMPLE_PCAP = PROJECT_ROOT / "sample_pcaps" / "test.pcap"
EXPECTED_RESPONSE_KEYS = {
    "filename",
    "analysis",
    "capture_summary",
    "devices",
    "conversations",
    "story",
    "timeline",
}


@pytest.fixture(autouse=True)
def reset_current_capture():
    for key in upload_module.CURRENT_CAPTURE:
        upload_module.CURRENT_CAPTURE[key] = None

    yield

    for key in upload_module.CURRENT_CAPTURE:
        upload_module.CURRENT_CAPTURE[key] = None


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
    assert payload["filename"] == "sample.pcap"
    assert payload["analysis"]["total_packets"] > 0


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
    def fail_parser(_file_path: str):
        raise RuntimeError("private parser detail")

    monkeypatch.setattr(upload_module, "parse_pcap", fail_parser)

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
