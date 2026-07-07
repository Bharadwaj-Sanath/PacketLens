"""Production-style PacketLens release smoke test.

Run this after starting the FastAPI API and a production frontend preview.
The script uploads only the repository's deterministic synthetic demo capture,
verifies all evidence endpoints, and prints backend and end-to-end timing data.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import time
from urllib.parse import urlsplit

import httpx

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_FILENAME = "packetlens-demo.pcap"
SAMPLE_CAPTURE = PROJECT_ROOT / "sample_pcaps" / SAMPLE_FILENAME
SAMPLE_RESPONSE_PATH = "/demo_capture_response.json"
CAPTURE_ENDPOINTS = ("devices", "conversations", "story", "timeline")
WEB_ROUTES = (
    "/dashboard",
    "/devices",
    "/connections",
    "/timeline",
    "/replay",
    "/story",
    "/report",
)
SECURITY_HEADERS = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
}
EXPECTED_PACKET_COUNT = 48
EXPECTED_EVENT_COUNT = 32
EXPECTED_HIGHER_LEVEL_EVENT_COUNT = 20
EXPECTED_HIGHER_LEVEL_LINKED_PACKETS = 39
EXPECTED_HIGHER_LEVEL_COVERAGE = 81.25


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


def _print_timings(processing: dict, wall_ms: float) -> None:
    print("Upload timing:")
    for key in (
        "upload_ms",
        "parse_ms",
        "analysis_ms",
        "processing_ms",
        "total_ms",
    ):
        value = processing.get(key)
        if isinstance(value, (int, float)):
            print(f"  {key}: {value:.3f} ms")
    print(f"  client_wall_ms: {wall_ms:.3f} ms")


def run_api_checks(client: httpx.Client, api_url: str, origin: str) -> None:
    root = client.get(f"{api_url}/")
    _expect_status(root, 200, "API root")
    if root.json().get("version") != "0.2.0":
        raise RuntimeError("API root did not report PacketLens version 0.2.0.")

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

    _pass("API version, health and security headers")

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

    started = time.perf_counter()
    with SAMPLE_CAPTURE.open("rb") as capture_file:
        upload = client.post(
            f"{api_url}/upload",
            files={
                "file": (
                    SAMPLE_FILENAME,
                    capture_file,
                    "application/vnd.tcpdump.pcap",
                )
            },
        )
    wall_ms = (time.perf_counter() - started) * 1000

    _expect_status(upload, 200, "synthetic demo capture upload")
    payload = upload.json()
    capture_id = payload.get("capture_id")

    if not isinstance(capture_id, str) or not capture_id:
        raise RuntimeError("Upload response did not contain a capture_id.")

    if payload.get("filename") != SAMPLE_FILENAME:
        raise RuntimeError("Upload response filename did not match the fixture.")

    summary = payload.get("capture_summary", {})
    processing = payload.get("processing", {})

    if summary.get("total_packets") != EXPECTED_PACKET_COUNT:
        raise RuntimeError(
            f"Synthetic demo did not produce {EXPECTED_PACKET_COUNT} packets."
        )

    if processing.get("frames_processed") != EXPECTED_PACKET_COUNT:
        raise RuntimeError(
            f"Synthetic demo did not process {EXPECTED_PACKET_COUNT} frames."
        )

    if processing.get("unsupported_frames") != 0:
        raise RuntimeError("Synthetic demo unexpectedly contained unsupported frames.")

    _pass("Synthetic demo PCAP upload")
    _print_timings(processing, wall_ms)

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

    expected_reconstruction = {
        "event_count": EXPECTED_EVENT_COUNT,
        "higher_level_event_count": EXPECTED_HIGHER_LEVEL_EVENT_COUNT,
        "higher_level_linked_packets": EXPECTED_HIGHER_LEVEL_LINKED_PACKETS,
        "higher_level_evidence_coverage_percent": EXPECTED_HIGHER_LEVEL_COVERAGE,
    }
    for key, expected in expected_reconstruction.items():
        if reconstruction_payload.get(key) != expected:
            raise RuntimeError(
                f"Synthetic demo reconstruction {key!r}: expected "
                f"{expected!r}, got {reconstruction_payload.get(key)!r}."
            )

    events_response = client.get(f"{api_url}/captures/{capture_id}/events")
    _expect_status(events_response, 200, "reconstructed events")
    events = events_response.json()

    if not isinstance(events, list) or len(events) != EXPECTED_EVENT_COUNT:
        raise RuntimeError(
            "Synthetic demo did not return all reconstructed events."
        )

    event_types = {event.get("event_type") for event in events}
    required_types = {
        "dns_transaction_matched",
        "http_transaction_matched",
        "icmp_echo_matched",
        "sip_call_observed",
        "sip_dtmf_relay",
        "tcp_connection_established",
        "tcp_connection_closed",
        "tcp_connection_reset",
    }
    missing_types = required_types - event_types
    if missing_types:
        raise RuntimeError(
            f"Synthetic demo missed event types: {sorted(missing_types)}"
        )

    higher_level_events = [
        event for event in events if event.get("event_type") != "flow_observed"
    ]
    first_event = higher_level_events[0]
    event_id = first_event.get("event_id")
    packet_number = first_event.get("evidence", {}).get("first_packet_number")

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
                    "demo.txt",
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

    sample = client.get(f"{web_url}{SAMPLE_RESPONSE_PATH}")
    _expect_status(sample, 200, "frontend sample response")
    sample_payload = sample.json()

    if sample_payload.get("capture_id") is not None:
        raise RuntimeError("Built-in sample must not contain a backend capture ID.")

    if sample_payload.get("filename") != SAMPLE_FILENAME:
        raise RuntimeError("Built-in sample response used the wrong filename.")

    if len(sample_payload.get("events", [])) != EXPECTED_EVENT_COUNT:
        raise RuntimeError("Built-in sample response was not fully hydrated.")

    _pass("Frontend SPA routes and complete built-in sample")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verify a running PacketLens v0.2.0 release candidate."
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
        default=90.0,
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

    print("PacketLens v0.2.0 release smoke test passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
