import { useMemo } from "react";
import {
    ArrowRight,
    Clock3,
    ExternalLink,
    Network,
    RadioTower,
} from "lucide-react";
import { Link, useNavigate } from "react-router-dom";

import "./ReplayPage.css";

import PageState from "../components/common/PageState";
import CapturePlayback from "../components/playback/CapturePlayback";
import NetworkReplayMap, {
    type ReplayFlowTarget,
} from "../components/replay/NetworkReplayMap";
import { useAnalysis } from "../hooks/useAnalysis";
import { useCaptureData } from "../hooks/useCaptureData";
import { useCapturePlayback } from "../hooks/useCapturePlayback";
import type { ReconstructedEvent, TimelineEvent } from "../types/analysis";
import {
    formatCount,
    formatNumber,
    formatTimestamp,
} from "../utils/format";
import { isMeaningfulReconstructedEvent } from "../utils/reconstructionPresentation";

const MINIMUM_VISUAL_DURATION_SECONDS = 4;
const TIMESTAMP_EPSILON = 0.000_001;

type CurrentCommunication = {
    key: string;
    sourceIp: string;
    destinationIp: string;
    protocol: string;
    packetCount: number;
};

function clamp(value: number, minimum: number, maximum: number): number {
    return Math.min(Math.max(value, minimum), maximum);
}

function lowerBound(values: number[], target: number): number {
    let low = 0;
    let high = values.length;

    while (low < high) {
        const middle = Math.floor((low + high) / 2);

        if (values[middle] < target) {
            low = middle + 1;
        } else {
            high = middle;
        }
    }

    return low;
}

function upperBound(values: number[], target: number): number {
    let low = 0;
    let high = values.length;

    while (low < high) {
        const middle = Math.floor((low + high) / 2);

        if (values[middle] <= target) {
            low = middle + 1;
        } else {
            high = middle;
        }
    }

    return low;
}

function toVisualOffsets(
    timestamps: number[],
    captureStart: number,
    duration: number,
    visualDuration: number
): number[] {
    if (duration <= 0 || visualDuration <= 0) {
        return timestamps.map(() => 0);
    }

    return timestamps.map((timestamp) =>
        clamp(
            ((timestamp - captureStart) / duration) * visualDuration,
            0,
            visualDuration
        )
    );
}

function getReplayWindowSeconds(
    visualDuration: number,
    isTimeExpanded: boolean
): number {
    if (visualDuration <= 0) return 0;

    if (isTimeExpanded) {
        return Math.min(Math.max(visualDuration / 4, 0.9), 1.4);
    }

    if (visualDuration < 1) return visualDuration;

    return Math.min(Math.max(visualDuration / 120, 1), 5);
}

function formatWindow(seconds: number): string {
    if (seconds < 1) {
        return `${Math.max(Math.round(seconds * 1000), 1)} ms`;
    }

    return `${seconds.toFixed(seconds < 2 ? 1 : 0)} s`;
}

function groupCurrentCommunications(
    events: TimelineEvent[]
): CurrentCommunication[] {
    const grouped = new Map<string, CurrentCommunication>();

    for (const event of events) {
        const protocol = event.protocol || "Unknown";
        const key = `${event.source_ip}|${event.destination_ip}|${protocol}`;
        const existing = grouped.get(key);

        if (existing) {
            existing.packetCount += 1;
            continue;
        }

        grouped.set(key, {
            key,
            sourceIp: event.source_ip,
            destinationIp: event.destination_ip,
            protocol,
            packetCount: 1,
        });
    }

    return [...grouped.values()].sort(
        (left, right) =>
            right.packetCount - left.packetCount ||
            left.protocol.localeCompare(right.protocol)
    );
}

export default function ReplayPage() {
    const { data } = useAnalysis();

    return (
        <ReplayPageContent
            key={`${data?.capture_id ?? "local"}:${data?.filename ?? "empty"}`}
        />
    );
}

function ReplayPageContent() {
    const navigate = useNavigate();
    const {
        analysis,
        devices,
        reconstructedEvents,
        timeline,
    } = useCaptureData();

    const packetEvents = useMemo(
        () =>
            (timeline.data ?? [])
                .slice()
                .sort((left, right) => left.timestamp - right.timestamp),
        [timeline.data]
    );
    const packetTimestamps = useMemo(
        () => packetEvents.map((event) => event.timestamp),
        [packetEvents]
    );

    const meaningfulEvents = useMemo(
        () =>
            (reconstructedEvents.data ?? [])
                .filter(isMeaningfulReconstructedEvent)
                .slice()
                .sort((left, right) => left.start_time - right.start_time),
        [reconstructedEvents.data]
    );

    const reconstructedStepTimestamps = useMemo(
        () => meaningfulEvents.map((event) => event.start_time),
        [meaningfulEvents]
    );

    const playback = useCapturePlayback(packetTimestamps, {
        stepTimestamps: reconstructedStepTimestamps,
        minimumVisualDurationSeconds: MINIMUM_VISUAL_DURATION_SECONDS,
    });

    const packetVisualOffsets = useMemo(
        () =>
            toVisualOffsets(
                packetTimestamps,
                playback.captureStart,
                playback.duration,
                playback.visualDuration
            ),
        [
            packetTimestamps,
            playback.captureStart,
            playback.duration,
            playback.visualDuration,
        ]
    );
    const reconstructedVisualOffsets = useMemo(
        () =>
            toVisualOffsets(
                reconstructedStepTimestamps,
                playback.captureStart,
                playback.duration,
                playback.visualDuration
            ),
        [
            playback.captureStart,
            playback.duration,
            playback.visualDuration,
            reconstructedStepTimestamps,
        ]
    );

    const replayWindowSeconds = getReplayWindowSeconds(
        playback.visualDuration,
        playback.isTimeExpanded
    );
    const replayWindowStartVisual =
        playback.currentVisualOffset - replayWindowSeconds;

    const activePacketEvents = useMemo(() => {
        if (packetEvents.length === 0) return [];

        const startIndex = lowerBound(
            packetVisualOffsets,
            replayWindowStartVisual
        );
        const endIndex = upperBound(
            packetVisualOffsets,
            playback.currentVisualOffset + TIMESTAMP_EPSILON
        );

        return packetEvents.slice(startIndex, endIndex);
    }, [
        packetEvents,
        packetVisualOffsets,
        playback.currentVisualOffset,
        replayWindowStartVisual,
    ]);

    const currentReconstructedEvents = useMemo(
        () =>
            meaningfulEvents
                .filter((_, index) => {
                    const visualOffset = reconstructedVisualOffsets[index] ?? 0;
                    return (
                        visualOffset >= replayWindowStartVisual &&
                        visualOffset <=
                            playback.currentVisualOffset + TIMESTAMP_EPSILON
                    );
                })
                .sort((left, right) => right.start_time - left.start_time)
                .slice(0, 4),
        [
            meaningfulEvents,
            playback.currentVisualOffset,
            reconstructedVisualOffsets,
            replayWindowStartVisual,
        ]
    );

    const activeEndpointCount = useMemo(
        () =>
            new Set(
                activePacketEvents.flatMap((event) => [
                    event.source_ip,
                    event.destination_ip,
                ])
            ).size,
        [activePacketEvents]
    );

    const currentCommunications = useMemo(
        () => groupCurrentCommunications(activePacketEvents),
        [activePacketEvents]
    );

    const protocolCounts = useMemo(() => {
        const counts = new Map<string, number>();

        for (const event of activePacketEvents) {
            counts.set(event.protocol, (counts.get(event.protocol) ?? 0) + 1);
        }

        return [...counts.entries()].sort(
            (left, right) => right[1] - left[1]
        );
    }, [activePacketEvents]);

    if (!analysis) {
        return (
            <PageState title="Upload a capture first">
                Network Replay visualizes the latest analyzed capture.
            </PageState>
        );
    }

    const dominantProtocol = protocolCounts[0]?.[0] ?? "No activity";
    const currentMomentLabel = formatTimestamp(playback.currentTimestamp);
    const windowLabel = playback.isTimeExpanded
        ? `Last ${formatWindow(replayWindowSeconds)} of visual replay`
        : `Last ${formatWindow(replayWindowSeconds)} of activity`;

    function openFlow(target: ReplayFlowTarget) {
        const search = new URLSearchParams({
            source: target.sourceIp,
            destination: target.destinationIp,
            protocol: target.protocol,
        });

        navigate(`/connections?${search.toString()}`);
    }

    return (
        <div className="replay-page">
            <header className="replay-page__header">
                <div>
                    <p className="replay-page__kicker">VISUAL REPLAY</p>
                    <h1>Network Replay</h1>
                    <p>
                        Watch recorded communications appear across the capture.
                        Dotted curves show observed paths, while moving pulses show
                        packet direction near the current playback position. This is
                        saved evidence, not live traffic.
                    </p>
                </div>

                <Link className="replay-page__timeline-link" to="/timeline">
                    <Clock3 size={17} />
                    Open Timeline evidence
                </Link>
            </header>

            <CapturePlayback playback={playback} />

            <section className="replay-workspace">
                <div className="replay-canvas-card">
                    <div className="replay-canvas-card__heading">
                        <div>
                            <p>COMMUNICATION MAP</p>
                            <h2>{currentMomentLabel}</h2>
                        </div>

                        <div className="replay-canvas-card__window">
                            <RadioTower size={16} />
                            {windowLabel}
                        </div>
                    </div>

                    <NetworkReplayMap
                        devices={devices.data ?? []}
                        contextEvents={packetEvents}
                        activeEvents={activePacketEvents}
                        onOpenEndpoint={(ipAddress) =>
                            navigate(`/devices?device=${encodeURIComponent(ipAddress)}`)
                        }
                        onOpenFlow={openFlow}
                    />

                    <div className="replay-legend" aria-label="Replay map legend">
                        <div className="replay-legend__protocols">
                            {[
                                ["DNS", "dns"],
                                ["TCP / TLS", "tls"],
                                ["QUIC", "quic"],
                                ["ICMP", "icmp"],
                                ["SIP / HTTP", "application"],
                                ["Other", "other"],
                            ].map(([label, kind]) => (
                                <span key={label}>
                                    <i className={`replay-legend__dot replay-legend__dot--${kind}`} />
                                    {label}
                                </span>
                            ))}
                        </div>
                        <p>
                            Main host = most active address in this capture. Dotted
                            paths are observed communications; moving pulses are
                            active in the current window.
                        </p>
                    </div>
                </div>

                <aside className="replay-activity-panel">
                    <div className="replay-activity-panel__heading">
                        <p>CURRENT WINDOW</p>
                        <h2>Activity now</h2>
                    </div>

                    <div className="replay-activity-metrics">
                        <ReplayMetric
                            label="Packet events"
                            value={formatNumber(activePacketEvents.length)}
                        />
                        <ReplayMetric
                            label="Active endpoints"
                            value={formatNumber(activeEndpointCount)}
                        />
                        <ReplayMetric
                            label="Directed links"
                            value={formatNumber(currentCommunications.length)}
                        />
                        <ReplayMetric
                            label="Most observed label"
                            value={dominantProtocol}
                        />
                    </div>

                    <section className="replay-communications">
                        <div className="replay-communications__heading">
                            <p>VISIBLE COMMUNICATIONS</p>
                            <h3>Packet direction now</h3>
                        </div>

                        {currentCommunications.length > 0 ? (
                            <div className="replay-communications__list">
                                {currentCommunications.slice(0, 3).map((communication) => (
                                    <button
                                        key={communication.key}
                                        type="button"
                                        className="replay-communication"
                                        onClick={() => openFlow(communication)}
                                    >
                                        <span className="replay-communication__protocol">
                                            {communication.protocol}
                                        </span>
                                        <strong>
                                            {communication.sourceIp}
                                            <ArrowRight size={13} />
                                            {communication.destinationIp}
                                        </strong>
                                        <span>
                                            {formatCount(
                                                communication.packetCount,
                                                "packet"
                                            )}
                                        </span>
                                    </button>
                                ))}
                            </div>
                        ) : (
                            <div className="replay-communications__empty">
                                No packet pulse is active at this exact moment. Play
                                or scrub to another point; dotted paths remain as
                                capture context.
                            </div>
                        )}
                    </section>

                    <section className="replay-current-events">
                        <div className="replay-current-events__heading">
                            <div>
                                <p>RECONSTRUCTED ACTIVITY</p>
                                <h3>Evidence-backed events</h3>
                            </div>
                            <Network size={18} />
                        </div>

                        {currentReconstructedEvents.length > 0 ? (
                            <div className="replay-current-events__list">
                                {currentReconstructedEvents.map((event) => (
                                    <ReplayEventLink key={event.event_id} event={event} />
                                ))}
                            </div>
                        ) : (
                            <div className="replay-current-events__empty">
                                <p>No reconstructed event occurred in this window.</p>
                                <span>
                                    Packet pulses can still appear when traffic was
                                    observed without a higher-level transaction.
                                </span>
                            </div>
                        )}
                    </section>

                    <div className="replay-activity-panel__footer">
                        <span>
                            {formatCount(
                                playback.reachedEventCount,
                                "packet event"
                            )}{" "}
                            reached
                        </span>
                        <span>
                            {Math.round(playback.progressPercent)}% through capture
                        </span>
                    </div>
                </aside>
            </section>
        </div>
    );
}

function ReplayMetric({ label, value }: { label: string; value: string }) {
    return (
        <div className="replay-activity-metric">
            <span>{label}</span>
            <strong title={value}>{value}</strong>
        </div>
    );
}

function ReplayEventLink({ event }: { event: ReconstructedEvent }) {
    const search = new URLSearchParams({
        mode: "reconstructed",
        eventId: event.event_id,
    });

    return (
        <Link
            className="replay-event-link"
            to={`/timeline?${search.toString()}`}
        >
            <span className="replay-event-link__time">
                {formatTimestamp(event.start_time)}
            </span>
            <strong>{event.title}</strong>
            <p>{event.summary}</p>
            <span className="replay-event-link__route">
                {event.source_ip} ↔ {event.destination_ip}
                <ExternalLink size={14} />
            </span>
            <ArrowRight className="replay-event-link__arrow" size={17} />
        </Link>
    );
}
