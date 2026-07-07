"""Batch-check arbitrary PCAP/PCAPNG files through the PacketLens API stack."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import time

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.app.api.main import app
from backend.app.storage.capture_store import CAPTURE_STORE

SUPPORTED_SUFFIXES = {".pcap", ".pcapng"}


def _capture_paths(values: list[str]) -> list[Path]:
    paths: list[Path] = []
    for raw in values:
        candidate = Path(raw).expanduser().resolve()
        if candidate.is_dir():
            paths.extend(
                path
                for path in candidate.rglob("*")
                if path.is_file() and path.suffix.lower() in SUPPORTED_SUFFIXES
            )
        elif candidate.is_file() and candidate.suffix.lower() in SUPPORTED_SUFFIXES:
            paths.append(candidate)
        else:
            raise SystemExit(f"Not a PCAP/PCAPNG file or directory: {candidate}")
    return sorted(set(paths), key=lambda path: str(path).lower())


def _check_capture(client: TestClient, path: Path) -> dict:
    started = time.perf_counter()
    response = client.post(
        "/upload",
        files={
            "file": (
                path.name,
                path.read_bytes(),
                "application/octet-stream",
            )
        },
    )
    wall_ms = round((time.perf_counter() - started) * 1000, 3)

    result: dict = {
        "capture": str(path),
        "size_bytes": path.stat().st_size,
        "http_status": response.status_code,
        "wall_ms": wall_ms,
    }
    if response.status_code != 200:
        try:
            result["detail"] = response.json().get("detail")
        except ValueError:
            result["detail"] = response.text[:300]
        result["status"] = "FAIL"
        return result

    payload = response.json()
    capture_id = payload["capture_id"]
    processing = payload["processing"]
    summary = payload["capture_summary"]
    reconstruction = client.get(
        f"/captures/{capture_id}/reconstruction"
    ).json()
    events = client.get(f"/captures/{capture_id}/events").json()
    devices = client.get(f"/captures/{capture_id}/devices").json()
    conversations = client.get(
        f"/captures/{capture_id}/conversations"
    ).json()
    timeline = client.get(f"/captures/{capture_id}/timeline").json()

    errors: list[str] = []
    if summary["total_frames"] != processing["frames_processed"]:
        errors.append("frame count mismatch")
    if summary["total_packets"] != processing["analyzed_packets"]:
        errors.append("analyzed packet count mismatch")
    if len(timeline) != processing["analyzed_packets"]:
        errors.append("timeline length mismatch")
    if reconstruction["event_count"] != len(events):
        errors.append("event count mismatch")
    if not 0 <= reconstruction["evidence_coverage_percent"] <= 100:
        errors.append("invalid flow evidence coverage")
    if not 0 <= reconstruction["higher_level_evidence_coverage_percent"] <= 100:
        errors.append("invalid higher-level evidence coverage")

    for event in events[:5]:
        packet_number = event.get("evidence", {}).get("first_packet_number")
        if not isinstance(packet_number, int):
            errors.append("event missing first packet reference")
            break
        packet_response = client.get(
            f"/captures/{capture_id}/packets/{packet_number}"
        )
        if packet_response.status_code != 200:
            errors.append("packet evidence endpoint failed")
            break

    result.update(
        {
            "frames": processing["frames_processed"],
            "analyzed": processing["analyzed_packets"],
            "unsupported": processing["unsupported_frames"],
            "is_partial": processing["is_partial"],
            "limit_reason": processing["limit_reason"],
            "endpoints": len(devices),
            "flows": len(conversations),
            "events": len(events),
            "higher_level_events": reconstruction["higher_level_event_count"],
            "higher_level_coverage_percent": reconstruction[
                "higher_level_evidence_coverage_percent"
            ],
            "parse_ms": processing["parse_ms"],
            "analysis_ms": processing["analysis_ms"],
            "processing_ms": processing["processing_ms"],
            "total_ms": processing["total_ms"],
            "errors": errors,
            "status": "PASS" if not errors else "FAIL",
        }
    )
    return result


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run PacketLens compatibility checks on PCAP/PCAPNG files."
    )
    parser.add_argument(
        "paths",
        nargs="+",
        help="Capture files or directories. Directories are searched recursively.",
    )
    parser.add_argument("--json-output", type=Path)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    paths = _capture_paths(args.paths)
    if not paths:
        raise SystemExit("No PCAP or PCAPNG files were found.")

    CAPTURE_STORE.clear()
    client = TestClient(app, raise_server_exceptions=False)
    results = []
    for path in paths:
        result = _check_capture(client, path)
        results.append(result)
        print(
            f"[{result['status']}] {path.name}: "
            f"HTTP {result['http_status']}, "
            f"{result.get('analyzed', 0)}/{result.get('frames', 0)} analyzed, "
            f"{result.get('higher_level_events', 0)} higher-level events, "
            f"{result.get('wall_ms', 0)} ms wall"
        )
        if result.get("errors"):
            for error in result["errors"]:
                print(f"  - {error}")
        if result.get("detail"):
            print(f"  - {result['detail']}")
        CAPTURE_STORE.clear()

    report = {
        "passed": all(result["status"] == "PASS" for result in results),
        "results": results,
    }
    if args.json_output:
        output = args.json_output.expanduser().resolve()
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Report written to {output}")

    if not report["passed"]:
        raise SystemExit(1)

    print(f"All {len(results)} compatibility captures passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
