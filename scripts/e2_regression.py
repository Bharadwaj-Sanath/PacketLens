"""Run PacketLens E2 reconstruction regression checks on six real captures.

The capture files remain outside the public repository. By default this script
looks in the sibling ``project_assets/captures`` directory used during local
PacketLens development.
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys
import time
from typing import Any, Callable

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CAPTURE_DIR = PROJECT_ROOT.parent / "project_assets" / "captures"

sys.path.insert(0, str(PROJECT_ROOT))

from backend.app.analysis.conversation_engine import build_conversations  # noqa: E402
from backend.app.analysis.reconstruction_engine import reconstruct_events  # noqa: E402
from backend.app.parser.pcap_parser import parse_capture  # noqa: E402


@dataclass(frozen=True)
class ExpectedCapture:
    filename: str
    frames: int
    analyzed: int
    unsupported: int
    flow_events: int
    higher_level_events: int
    higher_level_linked_packets: int
    higher_level_coverage: float
    higher_level_types: dict[str, int]
    extra_check: Callable[[list[Any]], None] | None = None


def _events_of_type(events: list[Any], event_type: str) -> list[Any]:
    return [event for event in events if event.event_type == event_type]


def _check_sip(events: list[Any]) -> None:
    dtmf = _events_of_type(events, "sip_dtmf_relay")
    signals = [event.attributes.get("signal") for event in dtmf]
    if signals != ["1", "3", "4", "2"]:
        raise AssertionError(f"unexpected DTMF sequence: {signals}")

    calls = _events_of_type(events, "sip_call_observed")
    if len(calls) != 1:
        raise AssertionError("expected one reconstructed SIP call")
    call = calls[0]
    if call.attributes.get("setup_status") != "established":
        raise AssertionError("SIP call setup was not reconstructed")
    if call.attributes.get("termination_status") != "not_observed":
        raise AssertionError("SIP call termination status changed unexpectedly")


def _check_fragments(events: list[Any]) -> None:
    fragments = _events_of_type(events, "ipv4_fragment_set_reconstructed")
    if len(fragments) != 1:
        raise AssertionError("expected one complete IPv4 fragment set")
    event = fragments[0]
    if event.evidence.packet_numbers != [1, 2]:
        raise AssertionError("fragment evidence packets changed")
    if event.attributes.get("reassembly_status") != "complete":
        raise AssertionError("fragment set is no longer reported complete")
    if event.attributes.get("payload_reassembled") is not False:
        raise AssertionError("PacketLens must not claim payload reassembly")


def _check_arp(events: list[Any]) -> None:
    higher_level = [
        event for event in events if event.event_type != "flow_observed"
    ]
    if higher_level:
        raise AssertionError("ARP-only capture produced false higher-level events")
    if any(event.directionality == "bidirectional" for event in events):
        raise AssertionError("ARP source-target records were marked bidirectional")


def _check_cmp(events: list[Any]) -> None:
    cmp_events = _events_of_type(events, "cmp_http_transaction_matched")
    if len(cmp_events) != 2:
        raise AssertionError("expected two CMP-over-HTTP transactions")
    payload_sets = [event.evidence.payload_packet_numbers for event in cmp_events]
    if payload_sets != [[6, 8], [12, 14]]:
        raise AssertionError(f"unexpected CMP payload evidence: {payload_sets}")
    if any(event.attributes.get("cmp_payload_decoded") is not False for event in cmp_events):
        raise AssertionError("PacketLens must not claim ASN.1 CMP body decoding")


EXPECTATIONS = [
    ExpectedCapture(
        filename="tfp_capture.pcapng",
        frames=1648,
        analyzed=673,
        unsupported=975,
        flow_events=15,
        higher_level_events=10,
        higher_level_linked_packets=602,
        higher_level_coverage=89.45,
        higher_level_types={
            "dns_transaction_matched": 4,
            "tcp_connection_closed": 2,
            "tcp_connection_established": 2,
            "tcp_session_observed": 2,
        },
    ),
    ExpectedCapture(
        filename="test.pcap",
        frames=9934,
        analyzed=9934,
        unsupported=0,
        flow_events=204,
        higher_level_events=269,
        higher_level_linked_packets=4051,
        higher_level_coverage=40.78,
        higher_level_types={
            "dns_transaction_matched": 162,
            "icmp_echo_matched": 4,
            "tcp_connection_closed": 23,
            "tcp_connection_established": 29,
            "tcp_connection_reset": 8,
            "tcp_session_observed": 43,
        },
    ),
    ExpectedCapture(
        filename="DTMFsipinfo.pcap",
        frames=32,
        analyzed=32,
        unsupported=0,
        flow_events=3,
        higher_level_events=21,
        higher_level_linked_packets=32,
        higher_level_coverage=100.0,
        higher_level_types={
            "sip_ack_observed": 5,
            "sip_call_observed": 1,
            "sip_dtmf_relay": 4,
            "sip_transaction_matched": 11,
        },
        extra_check=_check_sip,
    ),
    ExpectedCapture(
        filename="ipv4frags.pcap",
        frames=3,
        analyzed=3,
        unsupported=0,
        flow_events=1,
        higher_level_events=2,
        higher_level_linked_packets=3,
        higher_level_coverage=100.0,
        higher_level_types={
            "icmp_echo_matched": 1,
            "ipv4_fragment_set_reconstructed": 1,
        },
        extra_check=_check_fragments,
    ),
    ExpectedCapture(
        filename="220703_arp-storm.pcapng",
        frames=622,
        analyzed=622,
        unsupported=0,
        flow_events=303,
        higher_level_events=0,
        higher_level_linked_packets=0,
        higher_level_coverage=0.0,
        higher_level_types={},
        extra_check=_check_arp,
    ),
    ExpectedCapture(
        filename="cmp_IR_sequence_OpenSSL-Cryptlib.pcap",
        frames=17,
        analyzed=17,
        unsupported=0,
        flow_events=1,
        higher_level_events=7,
        higher_level_linked_packets=17,
        higher_level_coverage=100.0,
        higher_level_types={
            "cmp_http_transaction_matched": 2,
            "http_transaction_matched": 2,
            "tcp_connection_closed": 1,
            "tcp_connection_established": 1,
            "tcp_session_observed": 1,
        },
        extra_check=_check_cmp,
    ),
]


def _normalized_capture_name(name: str) -> str:
    path = Path(name)
    stem = re.sub(r"\(\d+\)$", "", path.stem).strip()
    return f"{stem}{path.suffix}".casefold()


def _find_capture(directory: Path, filename: str) -> Path:
    exact = directory / filename
    if exact.is_file():
        return exact

    expected_name = _normalized_capture_name(filename)
    matches = [
        path
        for path in directory.iterdir()
        if path.is_file()
        and _normalized_capture_name(path.name) == expected_name
    ]
    if len(matches) == 1:
        return matches[0]

    raise FileNotFoundError(f"missing regression capture: {filename}")


def _validate_capture(path: Path, expected: ExpectedCapture) -> dict[str, Any]:
    started = time.perf_counter()
    parsed = parse_capture(str(path))
    conversations = build_conversations(parsed.packets)
    result = reconstruct_events(parsed.packets, conversations)
    summary = result.summary

    if parsed.frames_processed != expected.frames:
        raise AssertionError(
            f"frames: expected {expected.frames}, got {parsed.frames_processed}"
        )
    if len(parsed.packets) != expected.analyzed:
        raise AssertionError(
            f"analyzed: expected {expected.analyzed}, got {len(parsed.packets)}"
        )
    if parsed.unsupported_frames != expected.unsupported:
        raise AssertionError(
            "unsupported: expected "
            f"{expected.unsupported}, got {parsed.unsupported_frames}"
        )
    if summary.flow_event_count != expected.flow_events:
        raise AssertionError(
            f"flow events: expected {expected.flow_events}, "
            f"got {summary.flow_event_count}"
        )
    if summary.higher_level_event_count != expected.higher_level_events:
        raise AssertionError(
            f"higher-level events: expected {expected.higher_level_events}, "
            f"got {summary.higher_level_event_count}"
        )
    if summary.higher_level_linked_packets != expected.higher_level_linked_packets:
        raise AssertionError(
            "higher-level linked packets: expected "
            f"{expected.higher_level_linked_packets}, "
            f"got {summary.higher_level_linked_packets}"
        )
    if summary.higher_level_evidence_coverage_percent != expected.higher_level_coverage:
        raise AssertionError(
            "higher-level coverage: expected "
            f"{expected.higher_level_coverage}, "
            f"got {summary.higher_level_evidence_coverage_percent}"
        )
    if summary.linked_packets != expected.analyzed:
        raise AssertionError("not every analyzed packet is linked to flow evidence")
    if summary.evidence_coverage_percent != (100.0 if expected.analyzed else 0.0):
        raise AssertionError("overall flow-evidence coverage is inconsistent")

    event_ids = [event.event_id for event in result.events]
    if len(event_ids) != len(set(event_ids)):
        raise AssertionError("reconstructed event IDs are not unique")

    packet_numbers = {packet.packet_number for packet in parsed.packets}
    for event in result.events:
        if not set(event.evidence.packet_numbers).issubset(packet_numbers):
            raise AssertionError(
                f"event {event.event_id} references an unknown packet"
            )

    observed_higher_types = Counter(
        event.event_type
        for event in result.events
        if event.event_type != "flow_observed"
    )
    if dict(sorted(observed_higher_types.items())) != expected.higher_level_types:
        raise AssertionError(
            "higher-level event types changed: expected "
            f"{expected.higher_level_types}, got "
            f"{dict(sorted(observed_higher_types.items()))}"
        )

    if expected.extra_check:
        expected.extra_check(result.events)

    elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
    return {
        "capture": expected.filename,
        "frames": parsed.frames_processed,
        "analyzed": len(parsed.packets),
        "unsupported": parsed.unsupported_frames,
        "flows": summary.flow_event_count,
        "higher_level_events": summary.higher_level_event_count,
        "higher_level_linked_packets": summary.higher_level_linked_packets,
        "higher_level_coverage_percent": (
            summary.higher_level_evidence_coverage_percent
        ),
        "elapsed_ms": elapsed_ms,
        "status": "PASS",
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Validate E2 reconstruction against six real PCAP fixtures."
    )
    parser.add_argument(
        "--capture-dir",
        type=Path,
        default=DEFAULT_CAPTURE_DIR,
        help=f"capture directory (default: {DEFAULT_CAPTURE_DIR})",
    )
    parser.add_argument(
        "--json-output",
        type=Path,
        help="optional path for a machine-readable regression report",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    capture_dir = args.capture_dir.resolve()
    if not capture_dir.is_dir():
        print(f"[FAIL] capture directory does not exist: {capture_dir}")
        return 2

    results: list[dict[str, Any]] = []
    failures: list[str] = []

    for expected in EXPECTATIONS:
        try:
            path = _find_capture(capture_dir, expected.filename)
            result = _validate_capture(path, expected)
            results.append(result)
            print(
                f"[PASS] {expected.filename}: "
                f"{result['analyzed']}/{result['frames']} analyzed, "
                f"{result['higher_level_events']} higher-level events, "
                f"{result['higher_level_coverage_percent']}% coverage, "
                f"{result['elapsed_ms']} ms local regression time"
            )
        except Exception as exc:  # noqa: BLE001 - audit must continue
            message = f"{expected.filename}: {exc}"
            failures.append(message)
            results.append(
                {
                    "capture": expected.filename,
                    "status": "FAIL",
                    "error": str(exc),
                }
            )
            print(f"[FAIL] {message}")

    report = {
        "engine_phase": "E2.8",
        "capture_directory": str(capture_dir),
        "passed": len(failures) == 0,
        "results": results,
    }
    if args.json_output:
        output = args.json_output.resolve()
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, indent=2) + "\n")
        print(f"Report written to {output}")

    if failures:
        print(f"\n{len(failures)} regression capture(s) failed.")
        return 1

    print("\nAll six E2 reconstruction regression captures passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
