from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def require(path: Path, snippets: list[str]) -> None:
    text = path.read_text(encoding="utf-8")
    missing = [snippet for snippet in snippets if snippet not in text]

    if missing:
        joined = "\n  - ".join(missing)
        raise SystemExit(f"{path.relative_to(ROOT)} is missing:\n  - {joined}")


def forbid(path: Path, snippets: list[str]) -> None:
    text = path.read_text(encoding="utf-8")
    present = [snippet for snippet in snippets if snippet in text]

    if present:
        joined = "\n  - ".join(present)
        raise SystemExit(f"{path.relative_to(ROOT)} still contains:\n  - {joined}")


def main() -> None:
    require(
        ROOT / "frontend/src/hooks/useCapturePlayback.ts",
        [
            "stepTimestamps?: number[];",
            "minimumVisualDurationSeconds?: number;",
            "const visualDuration =",
            "const playbackRate = visualDuration > 0 ? duration / visualDuration : 0;",
            "currentVisualOffset: number;",
            "seekVisual(offsetSeconds: number): void;",
            "elapsedSeconds * speed * playbackRate",
            "MAX_RENDER_FPS = 30",
            "previousDistinctOffset(stepOffsets",
            "nextDistinctOffset(stepOffsets",
        ],
    )
    require(
        ROOT / "frontend/src/components/playback/CapturePlayback.tsx",
        [
            "playback: PlaybackState",
            "Visual timing expanded · recorded span",
            "playback.seekVisual(nextOffset)",
            "Step to previous reconstructed event",
            "Step to next reconstructed event",
            "Capture playback position",
        ],
    )
    require(
        ROOT / "frontend/src/pages/ReplayPage.tsx",
        [
            "Network Replay",
            "<CapturePlayback playback={playback} />",
            "<NetworkReplayMap",
            "minimumVisualDurationSeconds: MINIMUM_VISUAL_DURATION_SECONDS",
            "toVisualOffsets(",
            "playback.currentVisualOffset",
            "contextEvents={packetEvents}",
            "VISIBLE COMMUNICATIONS",
            "Packet direction now",
            "Open Timeline evidence",
            "CURRENT WINDOW",
        ],
    )
    require(
        ROOT / "frontend/src/components/replay/NetworkReplayMap.tsx",
        [
            "Animated map of communication",
            "contextEvents: TimelineEvent[];",
            'className="network-replay-map__edge-path"',
            "network-replay-map__edge-active-guide",
            "network-replay-map__edge-pulse",
            "const pulseCount =",
            "--replay-pulse-duration",
            "Main host · most active address",
            "No pulse in this window",
            "markerEnd={`url(#replay-arrow-${edge.protocolKind})`}",
            "onOpenEndpoint(node.id)",
            "onOpenFlow({",
            "MAX_VISIBLE_ENDPOINTS = 11",
        ],
    )
    require(
        ROOT / "frontend/src/pages/ReplayPage.css",
        [
            ".network-replay-map",
            ".network-replay-map__edge-path",
            ".network-replay-map__edge-active-guide",
            ".network-replay-map__edge-pulse",
            "stroke-dasharray: 2 10;",
            "stroke-dasharray: 2.2 97.8;",
            "stroke-width: 1.35;",
            "stroke-width: 2.2;",
            "vector-effect: non-scaling-stroke;",
            ".network-replay-map__edge--active .network-replay-map__edge-path",
            "@keyframes replay-edge-pulse",
            ".replay-communications",
            "@keyframes replay-node-pulse",
            "@media (prefers-reduced-motion: reduce)",
        ],
    )
    require(
        ROOT / "frontend/src/App.tsx",
        [
            '() => import("./pages/ReplayPage")',
            'path="/replay"',
        ],
    )
    require(
        ROOT / "frontend/src/components/layout/navigation.ts",
        ['{ title: "Replay", path: "/replay", icon: Radar }'],
    )
    require(
        ROOT / "frontend/src/pages/DashboardPolished.tsx",
        [
            'aria-label="Clear current analysis"',
            'queryClient.cancelQueries({',
            'queryClient.removeQueries({',
            'setData(null);',
        ],
    )
    require(
        ROOT / "frontend/src/index.css",
        [
            ".filled-overview__clear-button",
        ],
    )
    require(
        ROOT / "frontend/src/pages/TimelinePage.tsx",
        [
            "Open Network Replay",
            '<Link to="/replay">',
        ],
    )
    forbid(
        ROOT / "frontend/src/pages/TimelinePage.tsx",
        [
            'import CapturePlayback from "../components/playback/CapturePlayback";',
            "<CapturePlayback",
        ],
    )

    forbid(
        ROOT / "frontend/src/components/replay/NetworkReplayMap.tsx",
        [
            'node.isPrimary ? "H"',
            "network-replay-map__edge-line",
            "network-replay-map__edge-path--",
            "strokeWidth = Math.min(7,",
            "const pulseWidth =",
            "network-replay-map__edge-pulse--busy",
        ],
    )

    print(
        "E4 playback audit passed: separate Replay route, visual network map, "
        "recorded-time controls, reconstructed-event stepping, visual-domain short-capture "
        "staging, neutral dotted context paths, thin active guides, short fixed-width directional pulses, current communication summaries, "
        "clear-analysis cleanup, Timeline handoff, reduced-motion handling, and endpoint/flow "
        "evidence navigation verified."
    )


if __name__ == "__main__":
    main()
