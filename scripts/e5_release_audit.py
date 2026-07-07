"""Static and fixture-level checks for PacketLens v0.2.0 release."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SAMPLE_PCAP = ROOT / "sample_pcaps" / "packetlens-demo.pcap"
SAMPLE_RESPONSE = ROOT / "frontend" / "public" / "demo_capture_response.json"


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"E5 release audit failed: {message}")


def _text(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def main() -> int:
    _require(SAMPLE_PCAP.is_file(), "curated demo PCAP is missing")
    _require(SAMPLE_RESPONSE.is_file(), "bundled demo response is missing")
    _require(SAMPLE_PCAP.stat().st_size < 200_000, "demo PCAP exceeds 200 KB")
    _require(
        SAMPLE_RESPONSE.stat().st_size < 250_000,
        "demo response exceeds 250 KB",
    )
    _require(
        not (ROOT / "sample_pcaps" / "test.pcap").exists(),
        "legacy test.pcap remains in the public sample directory",
    )
    _require(
        not (ROOT / "frontend" / "public" / "test_upload_response.json").exists(),
        "legacy built-in response remains in frontend/public",
    )

    payload = json.loads(SAMPLE_RESPONSE.read_text(encoding="utf-8"))
    _require(payload.get("capture_id") is None, "demo response contains capture ID")
    _require(
        payload.get("filename") == "packetlens-demo.pcap",
        "demo response filename is incorrect",
    )
    _require(
        payload.get("analysis", {}).get("total_packets") == 48,
        "demo response packet count changed",
    )
    _require(
        payload.get("capture_summary", {}).get("capture_duration") == 16.38,
        "demo duration changed",
    )
    _require(len(payload.get("devices", [])) == 9, "demo endpoint list incomplete")
    _require(
        len(payload.get("conversations", [])) == 12,
        "demo flow list incomplete",
    )
    _require(len(payload.get("timeline", [])) == 48, "demo timeline incomplete")
    _require(len(payload.get("events", [])) == 32, "demo events incomplete")
    _require(
        payload.get("reconstruction", {}).get("higher_level_event_count") == 20,
        "demo higher-level event count changed",
    )

    event_types = {event.get("event_type") for event in payload["events"]}
    expected_types = {
        "dns_transaction_matched",
        "http_transaction_matched",
        "icmp_echo_matched",
        "sip_call_observed",
        "sip_dtmf_relay",
        "tcp_connection_established",
        "tcp_connection_closed",
        "tcp_connection_reset",
    }
    _require(
        expected_types.issubset(event_types),
        f"demo event coverage missing {sorted(expected_types - event_types)}",
    )

    api_main = _text("backend/app/api/main.py")
    package = json.loads(_text("frontend/package.json"))
    app_routes = _text("frontend/src/App.tsx")
    dashboard = _text("frontend/src/pages/DashboardPolished.tsx")
    report_page = _text("frontend/src/pages/ReportsPage.tsx")
    report_css = _text("frontend/src/pages/ReportsPage.css")
    render = _text("render.yaml")
    readme = _text("README.md")
    smoke = _text("scripts/release_smoke.py")

    _require('APP_VERSION = "0.2.0"' in api_main, "FastAPI version is not 0.2.0")
    _require(package.get("version") == "0.2.0", "frontend version is not 0.2.0")
    _require('path="/replay"' in app_routes, "Replay route is missing")
    _require(
        '"/demo_capture_response.json"' in dashboard,
        "Overview does not load the curated demo response",
    )
    _require("window.print()" in report_page, "browser PDF/print action is missing")
    _require("JSON.stringify" in report_page, "JSON report export is missing")
    _require(
        'schema_version: "packetlens-report-0.2.0"' in report_page,
        "JSON report schema version is missing",
    )
    _require(
        "reconstructed_events: reconstructedEventList" in report_page,
        "JSON report omits reconstructed events",
    )
    _require("@media print" in report_css, "print stylesheet is missing")
    _require(
        "uvicorn backend.app.api.main:app" in render,
        "Render API start target is incorrect",
    )
    _require("--workers 1" in render, "Render API must use one worker")
    _require("packetlens-demo.pcap" in readme, "README demo path is stale")
    _require("/replay" in smoke, "release smoke test does not cover Replay")

    stale_terms = {
        "sample_pcaps/test.pcap": "legacy sample path",
        "test_upload_response.json": "legacy sample response path",
        "Create a `v0.1.0`": "legacy release tag",
        "currently analyzes IPv4 packets": "stale IPv4-only limitation",
        "does not inspect or decrypt application payloads": (
            "stale no-payload-inspection claim"
        ),
    }
    text_extensions = {".py", ".ts", ".tsx", ".css", ".json", ".md", ".yml", ".yaml"}
    excluded_parts = {"node_modules", "dist", ".git"}
    for path in ROOT.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in text_extensions:
            continue
        if excluded_parts.intersection(path.relative_to(ROOT).parts):
            continue
        if path.resolve() == Path(__file__).resolve():
            continue
        contents = path.read_text(encoding="utf-8")
        for term, label in stale_terms.items():
            _require(term not in contents, f"{label} remains in {path.relative_to(ROOT)}")

    populated_keep_files = [
        path
        for path in ROOT.rglob(".gitkeep")
        if path.parent != ROOT / "reports"
    ]
    _require(
        not populated_keep_files,
        "unnecessary .gitkeep files remain in populated directories",
    )

    print(
        "E5 release audit passed: v0.2.0 versions, curated demo, complete "
        "offline response, Replay route, exports, deployment target, and "
        "documentation consistency verified."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
