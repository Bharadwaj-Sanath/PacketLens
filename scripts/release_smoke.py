"""Production-style PacketLens release smoke test.

Run this after starting the FastAPI API and a production frontend preview.
The script uploads only the repository's deterministic synthetic capture and
verifies both capture summaries and evidence-backed reconstruction endpoints.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from urllib.parse import urlsplit

import httpx

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_CAPTURE = PROJECT_ROOT / "sample_pcaps" / "test.pcap"
CAPTURE_ENDPOINTS = ("devices", "conversations", "story", "timeline")
WEB_ROUTES = (
    "/dashboard",
    "/devices",
    "/connections",
    "/timeline",
    "/story",
    "/report",
)
SECURITY_HEADERS = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
}


def _base_url(value: str) -> str:
    normalized = value.strip().rstrip("/")
    parsed = urlsplit(normalized)

    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise argparse.ArgumentTypeError(
            "URLs must include an http:// or https:// scheme and hostname."
        )

    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise argparse.ArgumentTypeError(
            "Base URLs must not include a path, query, or fragment."
        )

    return normalized


def _expect_status(response: httpx.Response, expected: int, label: str) -> None:
    if response.status_code != expected:
        raise RuntimeError(
            f"{label}: expected HTTP {expected}, got {response.status_code}: "
            f"{response.text[:300]}"
        )


def _pass(label: str) -> None:
    print(f"[PASS] {label}")


def run_api_checks(client: httpx.Client, api_url: str, origin: str) -> None:
    health = client.get(f"{api_url}/healthz")
    _expect_status(health, 200, "health check")

    if health.json() != {"status": "ok"}:
        raise RuntimeError(f"health check returned unexpected JSON: {health.text}")

    for header, expected in SECURITY_HEADERS.items():
        actual = health.headers.get(header)
        if actual != expected:
            raise RuntimeError(
                f"health check header {header!r}: expected {expected!r}, "
                f"got {actual!r}"
            )

    _pass("API health and security headers")

    preflight = client.options(
        f"{api_url}/upload",
        headers={
            "Origin": origin,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    _expect_status(preflight, 200, "CORS preflight")

    if preflight.headers.get("access-control-allow-origin") != origin:
        raise RuntimeError(
            "CORS preflight did not return the requested frontend origin."
        )

    _pass("CORS preflight")

    compressed = client.get(
        f"{api_url}/openapi.json",
        headers={"Accept-Encoding": "gzip"},
    )
    _expect_status(compressed, 200, "gzip response")

    if compressed.headers.get("content-encoding") != "gzip":
        raise RuntimeError("OpenAPI response was not gzip-compressed.")

    _pass("Gzip compression")

    with SAMPLE_CAPTURE.open("rb") as capture_file:
        upload = client.post(
            f"{api_url}/upload",
            files={
                "file": (
                    "test.pcap",
                    capture_file,
                    "application/vnd.tcpdump.pcap",
                )
            },
        )

    _expect_status(upload, 200, "synthetic capture upload")
    payload = upload.json()
    capture_id = payload.get("capture_id")

    if not isinstance(capture_id, str) or not capture_id:
        raise RuntimeError("Upload response did not contain a capture_id.")

    if payload.get("filename") != "test.pcap":
        raise RuntimeError("Upload response filename did not match the fixture.")

    summary = payload.get("capture_summary", {})
    processing = payload.get("processing", {})

    if summary.get("total_packets") != 8:
        raise RuntimeError("Synthetic capture did not produce eight packets.")

    if processing.get("frames_processed") != 8:
        raise RuntimeError("Synthetic capture did not process eight frames.")

    _pass("Synthetic PCAP upload")

    for endpoint in CAPTURE_ENDPOINTS:
        response = client.get(f"{api_url}/captures/{capture_id}/{endpoint}")
        _expect_status(response, 200, f"capture {endpoint}")

        data = response.json()
        if not isinstance(data, list) or not data:
            raise RuntimeError(
                f"Capture endpoint {endpoint!r} returned no evidence rows."
            )

    _pass("Capture-specific result endpoints")

    reconstruction = client.get(
        f"{api_url}/captures/{capture_id}/reconstruction"
    )
    _expect_status(reconstruction, 200, "reconstruction summary")
    reconstruction_payload = reconstruction.json()

    if reconstruction_payload.get("higher_level_event_count") != 3:
        raise RuntimeError(
            "Synthetic capture did not produce three higher-level events."
        )

    if reconstruction_payload.get("higher_level_linked_packets") != 6:
        raise RuntimeError(
            "Synthetic capture higher-level packet evidence was incomplete."
        )

    if (
        reconstruction_payload.get(
            "higher_level_evidence_coverage_percent"
        )
        != 75.0
    ):
        raise RuntimeError(
            "Synthetic capture higher-level evidence coverage was unexpected."
        )

    events_response = client.get(
        f"{api_url}/captures/{capture_id}/events"
    )
    _expect_status(events_response, 200, "reconstructed events")
    events = events_response.json()

    if not isinstance(events, list) or len(events) != 6:
        raise RuntimeError(
            "Synthetic capture did not return all reconstructed events."
        )

    higher_level_events = [
        event for event in events if event.get("event_type") != "flow_observed"
    ]
    if len(higher_level_events) != 3:
        raise RuntimeError(
            "Synthetic capture reconstructed-event separation was unexpected."
        )

    first_event = higher_level_events[0]
    event_id = first_event.get("event_id")
    packet_number = first_event.get("evidence", {}).get(
        "first_packet_number"
    )

    if not isinstance(event_id, str) or not isinstance(packet_number, int):
        raise RuntimeError(
            "Reconstructed event did not expose packet evidence references."
        )

    event_response = client.get(
        f"{api_url}/captures/{capture_id}/events/{event_id}"
    )
    _expect_status(event_response, 200, "reconstructed event evidence")

    packet_response = client.get(
        f"{api_url}/captures/{capture_id}/packets/{packet_number}"
    )
    _expect_status(packet_response, 200, "reconstructed packet evidence")

    if packet_response.json().get("packet_number") != packet_number:
        raise RuntimeError(
            "Packet evidence endpoint returned the wrong parsed packet."
        )

    _pass("Reconstruction summary and packet evidence")

    unknown = client.get(
        f"{api_url}/captures/release-smoke-missing/devices"
    )
    _expect_status(unknown, 404, "unknown capture ID")
    _pass("Unknown capture ID handling")

    with SAMPLE_CAPTURE.open("rb") as capture_file:
        unsupported = client.post(
            f"{api_url}/upload",
            files={
                "file": (
                    "test.txt",
                    capture_file,
                    "application/octet-stream",
                )
            },
        )

    _expect_status(unsupported, 400, "unsupported extension")

    malformed = client.post(
        f"{api_url}/upload",
        files={
            "file": (
                "broken.pcap",
                b"not a capture file",
                "application/octet-stream",
            )
        },
    )
    _expect_status(malformed, 422, "malformed capture")
    _pass("Controlled upload errors")


def run_web_checks(client: httpx.Client, web_url: str) -> None:
    for route in WEB_ROUTES:
        response = client.get(f"{web_url}{route}")
        _expect_status(response, 200, f"frontend route {route}")

        body = response.text
        if 'id="root"' not in body or "PacketLens" not in body:
            raise RuntimeError(
                f"Frontend route {route!r} did not return the application shell."
            )

    sample = client.get(f"{web_url}/test_upload_response.json")
    _expect_status(sample, 200, "frontend sample response")

    if sample.json().get("capture_id") is not None:
        raise RuntimeError("Built-in sample must not contain a backend capture ID.")

    _pass("Frontend SPA routes and built-in sample")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verify a running PacketLens release candidate."
    )
    parser.add_argument(
        "--api-url",
        type=_base_url,
        default="http://127.0.0.1:8000",
    )
    parser.add_argument(
        "--web-url",
        type=_base_url,
        default="http://127.0.0.1:4173",
    )
    parser.add_argument(
        "--origin",
        type=_base_url,
        help="CORS origin to test. Defaults to --web-url.",
    )
    parser.add_argument(
        "--skip-web",
        action="store_true",
        help="Run only API checks.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    origin = args.origin or args.web_url

    with httpx.Client(
        timeout=args.timeout,
        follow_redirects=True,
        headers={"User-Agent": "PacketLens release smoke test"},
    ) as client:
        run_api_checks(client, args.api_url, origin)

        if not args.skip_web:
            run_web_checks(client, args.web_url)

    print("PacketLens release smoke test passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
