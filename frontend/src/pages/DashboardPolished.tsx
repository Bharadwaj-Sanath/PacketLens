import { useRef, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { motion } from "framer-motion";
import { ArrowRight, FileUp } from "lucide-react";

import UploadZone from "../components/upload/UploadZone";
import { useAnalysis } from "../hooks/useAnalysis";
import { useCaptureData } from "../hooks/useCaptureData";
import { uploadPCAP } from "../services/packetlens";
import type {
    Conversation,
    UploadResponse,
} from "../types/analysis";
import {
    getConversationStatus,
    groupTimelineEvents,
} from "../utils/captureInsights";
import { buildDashboardAssessment } from "../utils/dashboardInsights";
import {
    formatBytes,
    formatDuration,
    formatNumber,
} from "../utils/format";

export default function DashboardPolished() {
    const { data, notice, setData } = useAnalysis();
    const {
        devices: devicesQuery,
        conversations: conversationsQuery,
        timeline: timelineQuery,
    } = useCaptureData();

    const [loading, setLoading] = useState(false);
    const [slowUploadNotice, setSlowUploadNotice] = useState<string | null>(
        null
    );
    const [error, setError] = useState<string | null>(
        null
    );

    const compactInputRef =
        useRef<HTMLInputElement>(null);

    async function handleUpload(file: File) {
        setLoading(true);
        setError(null);
        setSlowUploadNotice(null);

        const slowUploadTimer = window.setTimeout(() => {
            setSlowUploadNotice(
                "The free demo API may be waking up. The first analysis after an idle period can take about a minute."
            );
        }, 4000);

        try {
            const response = await uploadPCAP(file);
            setData(response);
        } catch {
            setError(
                "Upload failed. Check that the backend is running and the file is a valid PCAP."
            );
        } finally {
            window.clearTimeout(slowUploadTimer);
            setSlowUploadNotice(null);
            setLoading(false);
        }
    }

    async function handleSampleCapture() {
        setLoading(true);
        setError(null);

        try {
            const response = await fetch(
                "/test_upload_response.json"
            );

            if (!response.ok) {
                throw new Error(
                    "Sample capture response was unavailable."
                );
            }

            const sample =
                (await response.json()) as UploadResponse;

            setData(sample);
        } catch {
            setError(
                "Sample capture could not be loaded. Try uploading a .pcap file instead."
            );
        } finally {
            setLoading(false);
        }
    }

    /* ================================================================
       EMPTY OVERVIEW
       ================================================================ */

    if (!data) {
        return (
            <motion.div
                initial={{
                    opacity: 0,
                    y: 8,
                }}
                animate={{
                    opacity: 1,
                    y: 0,
                }}
                transition={{
                    duration: 0.22,
                    ease: "easeOut",
                }}
                className="empty-dashboard"
            >
                <div className="empty-dashboard__grid">
                    <section className="empty-dashboard__intro">
                        <div className="empty-dashboard__hero">
                            <p className="empty-dashboard__kicker">
                                START HERE
                            </p>

                            <h1 className="empty-dashboard__title">
                                Understand a PCAP without
                                reading packets.
                            </h1>

                            <p className="empty-dashboard__description">
                                PacketLens turns raw captures
                                into a guided investigation:
                                what happened, what deserves
                                attention, and where to look
                                next.
                            </p>
                        </div>

                        <section className="empty-dashboard__feature-card">
                            <h2>
                                What PacketLens does
                            </h2>

                            <div className="empty-dashboard__steps">
                                <StepRow
                                    number={1}
                                    title="Explains what happened"
                                    detail="Plain-English capture summary"
                                />

                                <StepRow
                                    number={2}
                                    title="Prioritizes what matters"
                                    detail="Important devices, connections, and anomalies"
                                />

                                <StepRow
                                    number={3}
                                    title="Reconstructs activity"
                                    detail="Grouped timeline instead of a packet dump"
                                />

                                <StepRow
                                    number={4}
                                    title="Builds a report"
                                    detail="Exportable evidence for review or sharing"
                                />
                            </div>
                        </section>
                    </section>

                    <aside className="empty-dashboard__upload-card">
                        <p className="empty-dashboard__upload-kicker">
                            NEW ANALYSIS
                        </p>

                        <h2>Upload a capture</h2>

                        <p className="empty-dashboard__upload-description">
                            PCAP and PCAPNG supported
                        </p>

                        <div className="empty-dashboard__upload-zone">
                            <UploadZone
                                onFileSelected={
                                    handleUpload
                                }
                                disabled={loading}
                            />
                        </div>

                        <p className="empty-dashboard__privacy">
                            Processed locally · No
                            synthetic telemetry
                        </p>

                        {(loading || error || notice || slowUploadNotice) && (
                            <div className="empty-dashboard__notices">
                                {loading && (
                                    <Notice tone="info">
                                        Analyzing
                                        capture...
                                    </Notice>
                                )}

                                {slowUploadNotice && (
                                    <Notice tone="info">
                                        {slowUploadNotice}
                                    </Notice>
                                )}

                                {error && (
                                    <Notice tone="danger">
                                        {error}
                                    </Notice>
                                )}

                                {notice && (
                                    <Notice tone="danger">
                                        {notice}
                                    </Notice>
                                )}
                            </div>
                        )}
                    </aside>
                </div>

                <section className="empty-dashboard__sample-card">
                    <div className="empty-dashboard__sample-copy">
                        <span className="empty-dashboard__sample-dot" />

                        <div>
                            <p className="empty-dashboard__sample-title">
                                First time here?
                            </p>

                            <p className="empty-dashboard__sample-description">
                                Use the sample capture to
                                see a complete walkthrough
                                before uploading your own
                                traffic.
                            </p>
                        </div>
                    </div>

                    <button
                        type="button"
                        onClick={() =>
                            void handleSampleCapture()
                        }
                        disabled={loading}
                        className="empty-dashboard__sample-button"
                    >
                        {loading
                            ? "Analyzing..."
                            : "Analyze sample capture"}
                    </button>
                </section>
            </motion.div>
        );
    }

    /* ================================================================
       FILLED OVERVIEW
       ================================================================ */

    const deviceList =
        devicesQuery.data ??
        data.devices;

    const conversationList =
        conversationsQuery.data ??
        data.conversations;

    const timelineList =
        timelineQuery.data ??
        data.timeline;

    const completeData: UploadResponse = {
        ...data,
        devices: deviceList,
        conversations: conversationList,
        timeline: timelineList,
    };

    const assessment =
        buildDashboardAssessment(
            completeData
        );

    const protocols = Object.entries(
        data.analysis.protocol_distribution
    ).sort((a, b) => b[1] - a[1]);

    const dominantProtocol = protocols[0];

    const totalBytes =
        data.capture_summary.total_bytes;

    const endpointActivityBytes =
        deviceList.reduce(
            (total, device) =>
                total +
                device.bytes_sent +
                device.bytes_received,
            0
        );

    const largestConversation = [
        ...conversationList,
    ].sort(
        (a, b) =>
            b.total_bytes -
            a.total_bytes
    )[0];

    const mainDevice = [
        ...deviceList,
    ].sort(
        (a, b) =>
            b.packets_sent +
            b.packets_received -
            (a.packets_sent +
                a.packets_received)
    )[0];

    const mainDeviceTraffic = mainDevice
        ? ((mainDevice.bytes_sent +
              mainDevice.bytes_received) /
              Math.max(endpointActivityBytes, 1)) *
          100
        : 0;

    const unknownPackets =
        data.analysis
            .protocol_distribution
            .Unknown ?? 0;

    /*
     * Only connections that actually receive
     * the High volume badge are counted here.
     *
     * Review connections remain a separate state.
     */
    const highVolumeConnections =
        conversationList.filter(
            (conversation) =>
                getConversationStatus(
                    conversation
                ) === "High volume"
        ).length;

    const timelineGroups =
        groupTimelineEvents(
            timelineList
        );

    const topProtocols =
        protocols.slice(0, 2);

    const otherProtocolCount =
        protocols
            .slice(2)
            .reduce(
                (total, [, count]) =>
                    total + count,
                0
            );

    const trafficComposition = [
        ...topProtocols,

        ...(otherProtocolCount > 0
            ? [
                  [
                      "Other",
                      otherProtocolCount,
                  ] as [string, number],
              ]
            : []),
    ];

    const summaryHeadline =
        buildSummaryHeadline(
            dominantProtocol?.[0]
        );

    return (
        <motion.div
            initial={{
                opacity: 0,
                y: 6,
            }}
            animate={{
                opacity: 1,
                y: 0,
            }}
            transition={{
                duration: 0.2,
                ease: "easeOut",
            }}
            className="filled-overview"
        >
            <section className="filled-overview__header">
                <div className="filled-overview__identity">
                    <p className="filled-overview__kicker">
                        ANALYSIS COMPLETE
                    </p>

                    <h1 className="filled-overview__filename">
                        {data.filename}
                    </h1>

                    <p className="filled-overview__meta">
                        {formatNumber(
                            data.capture_summary
                                .total_packets
                        )}{" "}
                        packets

                        <span>·</span>

                        {formatNumber(
                            data.capture_summary
                                .unique_devices
                        )}{" "}
                        devices

                        <span>·</span>

                        {formatNumber(
                            conversationList.length
                        )}{" "}
                        conversations

                        <span>·</span>

                        {formatDuration(
                            data.capture_summary
                                .capture_duration
                        )}
                    </p>
                </div>

                <div className="filled-overview__replace-wrap">
                    <input
                        ref={compactInputRef}
                        hidden
                        type="file"
                        accept=".pcap,.pcapng"
                        onChange={(event) => {
                            const file =
                                event.target
                                    .files?.[0];

                            if (file) {
                                void handleUpload(
                                    file
                                );
                            }

                            event.currentTarget.value =
                                "";
                        }}
                    />

                    <button
                        type="button"
                        onClick={() =>
                            compactInputRef.current?.click()
                        }
                        disabled={loading}
                        className="filled-overview__replace-button"
                    >
                        <FileUp
                            size={15}
                            strokeWidth={1.8}
                        />

                        Replace capture
                    </button>
                </div>
            </section>

            <section
                className="filled-overview__metrics"
                aria-label="Capture metrics"
            >
                <OverviewMetric
                    label="PACKETS"
                    value={formatNumber(
                        data.capture_summary
                            .total_packets
                    )}
                />

                <OverviewMetric
                    label="DEVICES"
                    value={formatNumber(
                        data.capture_summary
                            .unique_devices
                    )}
                />

                <OverviewMetric
                    label="CONVERSATIONS"
                    value={formatNumber(
                        conversationList.length
                    )}
                />

                <OverviewMetric
                    label="DOMINANT"
                    value={
                        dominantProtocol?.[0] ??
                        "Unknown"
                    }
                />

                <OverviewMetric
                    label="TRAFFIC"
                    value={formatBytes(
                        totalBytes
                    )}
                />

                <OverviewMetric
                    label="DURATION"
                    value={formatDuration(
                        data.capture_summary
                            .capture_duration
                    )}
                />
            </section>

            {(loading || error || slowUploadNotice) && (
                <div className="filled-overview__notices">
                    {loading && (
                        <Notice tone="info">
                            Analyzing capture...
                        </Notice>
                    )}

                    {slowUploadNotice && (
                        <Notice tone="info">
                            {slowUploadNotice}
                        </Notice>
                    )}

                    {error && (
                        <Notice tone="danger">
                            {error}
                        </Notice>
                    )}
                </div>
            )}

            <section className="filled-overview__primary-grid">
                <SummaryPanel
                    headline={summaryHeadline}
                    mainDevice={
                        mainDevice?.ip_address
                    }
                    largestConversation={
                        largestConversation
                    }
                    unknownPackets={
                        unknownPackets
                    }
                />

                <HeuristicPanel
                    assessment={assessment}
                />
            </section>

            <section className="filled-overview__secondary-grid">
                <OverviewPanel title="Priority findings">
                    <div className="overview-findings">
                        {mainDevice && (
                            <FindingRow
                                title="Most active endpoint"
                                detail={`${mainDevice.ip_address} · ${Math.round(
                                    mainDeviceTraffic
                                )}% of endpoint activity`}
                                tone="cyan"
                            />
                        )}

                        {largestConversation && (
                            <FindingRow
                                title="Largest conversation"
                                detail={`${formatBytes(
                                    largestConversation.total_bytes
                                )} between ${
                                    largestConversation.source_ip
                                } and ${
                                    largestConversation.destination_ip
                                }`}
                                tone="purple"
                            />
                        )}

                        <FindingRow
                            title="Unknown protocol"
                            detail={
                                unknownPackets >
                                0
                                    ? `${formatNumber(
                                          unknownPackets
                                      )} packets need classification`
                                    : "No unclassified packets were observed"
                            }
                            tone={
                                unknownPackets >
                                0
                                    ? "crimson"
                                    : "slate"
                            }
                        />
                    </div>
                </OverviewPanel>

                <OverviewPanel title="Traffic composition">
                    <div className="overview-protocols">
                        {trafficComposition.map(
                            ([
                                protocol,
                                count,
                            ]) => (
                                <ProtocolLine
                                    key={
                                        protocol
                                    }
                                    protocol={
                                        protocol
                                    }
                                    count={count}
                                    percentage={
                                        (count /
                                            Math.max(
                                                data
                                                    .capture_summary
                                                    .total_packets,
                                                1
                                            )) *
                                        100
                                    }
                                />
                            )
                        )}
                    </div>
                </OverviewPanel>
            </section>

            <OverviewPanel
                title="Continue investigating"
                compact
            >
                <div className="overview-investigation-grid">
                    <InvestigationCard
                        label="DEVICES"
                        headline={
                            mainDevice
                                ? mainDevice.ip_address
                                : "Review devices"
                        }
                        detail={
                            mainDevice
                                ? `Most active · ${Math.round(
                                      mainDeviceTraffic
                                  )}% of endpoint activity`
                                : "Open discovered devices →"
                        }
                        to={
                            mainDevice
                                ? `/devices?device=${encodeURIComponent(
                                      mainDevice.ip_address
                                  )}`
                                : "/devices"
                        }
                        highlighted
                    />

                    <InvestigationCard
                        label="CONNECTIONS"
                        headline={`${formatNumber(
                            highVolumeConnections
                        )} marked high volume`}
                        detail={
                            highVolumeConnections > 0
                                ? "Open highlighted connection →"
                                : "No high-volume connections found"
                        }
                        to={
                            highVolumeConnections > 0
                                ? "/connections?status=High%20volume"
                                : "/connections"
                        }
                    />

                    <InvestigationCard
                        label="TIMELINE"
                        headline={`${formatNumber(
                            timelineGroups.length
                        )} activity windows`}
                        detail="Open timeline →"
                        to="/timeline"
                    />

                    <InvestigationCard
                        label="STORY"
                        headline="Analyst summary ready"
                        detail="Open story →"
                        to="/story"
                    />
                </div>
            </OverviewPanel>
        </motion.div>
    );
}

/* ================================================================
   EMPTY-STATE COMPONENTS
   ================================================================ */

function StepRow({
    number,
    title,
    detail,
}: {
    number: number;
    title: string;
    detail: string;
}) {
    return (
        <div className="empty-step">
            <span
                className={`empty-step__number ${
                    number === 1
                        ? "empty-step__number--active"
                        : ""
                }`}
            >
                {number}
            </span>

            <div className="empty-step__copy">
                <p className="empty-step__title">
                    {title}
                </p>

                <p className="empty-step__detail">
                    {detail}
                </p>
            </div>
        </div>
    );
}

/* ================================================================
   FILLED-OVERVIEW COMPONENTS
   ================================================================ */

function OverviewMetric({
    label,
    value,
}: {
    label: string;
    value: string;
}) {
    return (
        <div className="overview-metric">
            <p className="overview-metric__label">
                {label}
            </p>

            <p
                className="overview-metric__value"
                title={value}
            >
                {value}
            </p>
        </div>
    );
}

function OverviewPanel({
    title,
    children,
    compact = false,
}: {
    title: string;
    children: ReactNode;
    compact?: boolean;
}) {
    return (
        <motion.section
            initial={{
                opacity: 0,
                y: 4,
            }}
            animate={{
                opacity: 1,
                y: 0,
            }}
            transition={{
                duration: 0.16,
            }}
            className={`overview-panel ${
                compact
                    ? "overview-panel--compact"
                    : ""
            }`}
        >
            <h2 className="overview-panel__title">
                {title}
            </h2>

            {children}
        </motion.section>
    );
}

function SummaryPanel({
    headline,
    mainDevice,
    largestConversation,
    unknownPackets,
}: {
    headline: string;
    mainDevice?: string;
    largestConversation?: Conversation;
    unknownPackets: number;
}) {
    return (
        <motion.section
            initial={{
                opacity: 0,
                y: 4,
            }}
            animate={{
                opacity: 1,
                y: 0,
            }}
            transition={{
                duration: 0.16,
            }}
            className="overview-summary"
        >
            <p className="overview-summary__kicker">
                SUMMARY
            </p>

            <h2 className="overview-summary__headline">
                {headline}
            </h2>

            <p className="overview-summary__description">
                {mainDevice ??
                    "The leading endpoint"}{" "}
                was the most active observed endpoint.

                {largestConversation &&
                    " The largest observed conversation is available for review."}

                {unknownPackets > 0 &&
                    ` ${formatNumber(
                        unknownPackets
                    )} packets could not be classified.`}
            </p>

            <p className="overview-summary__next-label">
                Recommended next steps
            </p>

            <div className="overview-summary__actions">
                <Link
                    to="/devices"
                    className="overview-summary__button"
                >
                    Review top endpoint
                </Link>

                <Link
                    to="/connections"
                    className="overview-summary__button"
                >
                    Inspect largest conversation
                </Link>

                <Link
                    to="/timeline"
                    className="overview-summary__button overview-summary__button--danger"
                >
                    {unknownPackets > 0
                        ? "Open unknown traffic"
                        : "Open packet timeline"}
                </Link>
            </div>
        </motion.section>
    );
}

function HeuristicPanel({
    assessment,
}: {
    assessment: ReturnType<
        typeof buildDashboardAssessment
    >;
}) {
    const contributions =
        assessment.riskContributions.slice(
            0,
            2
        );

    return (
        <motion.section
            initial={{
                opacity: 0,
                y: 4,
            }}
            animate={{
                opacity: 1,
                y: 0,
            }}
            transition={{
                duration: 0.16,
            }}
            className="overview-risk"
        >
            <p className="overview-risk__kicker">
                HEURISTIC ASSESSMENT
            </p>

            <h2 className="overview-risk__verdict">
                {assessment.verdict}
            </h2>

            <div className="overview-risk__score-row">
                <span className="overview-risk__score">
                    {assessment.riskScore}
                </span>

                <span className="overview-risk__total">
                    /100
                </span>

                <span
                    className={`overview-risk__badge overview-risk__badge--${assessment.riskLabel.toLowerCase()}`}
                >
                    {assessment.riskLabel}
                </span>
            </div>

            <div className="overview-risk__divider" />

            <p className="overview-risk__why">
                Why this score
            </p>

            <div className="overview-risk__reasons">
                {contributions.map((item) => (
                    <div
                        key={item.label}
                        className="overview-risk__reason"
                    >
                        <span>
                            {formatRiskLabel(
                                item.label,
                                item.detail
                            )}
                        </span>

                        <strong>
                            +{item.points}
                        </strong>
                    </div>
                ))}
            </div>

            <p className="overview-risk__disclaimer">
                Not a malware verdict
            </p>
        </motion.section>
    );
}

function FindingRow({
    title,
    detail,
    tone,
}: {
    title: string;
    detail: string;
    tone:
        | "cyan"
        | "purple"
        | "crimson"
        | "slate";
}) {
    return (
        <div className="overview-finding">
            <span
                className={`overview-finding__dot overview-finding__dot--${tone}`}
            />

            <div>
                <p className="overview-finding__title">
                    {title}
                </p>

                <p className="overview-finding__detail">
                    {detail}
                </p>
            </div>
        </div>
    );
}

function ProtocolLine({
    protocol,
    count,
    percentage,
}: {
    protocol: string;
    count: number;
    percentage: number;
}) {
    return (
        <div className="overview-protocol">
            <div className="overview-protocol__labels">
                <span>{protocol}</span>

                <span>
                    {formatNumber(count)} packets
                </span>
            </div>

            <div className="overview-protocol__track">
                <div
                    className="overview-protocol__fill"
                    style={{
                        width: `${Math.min(
                            100,
                            Math.max(
                                percentage,
                                2
                            )
                        )}%`,

                        background:
                            getProtocolColor(
                                protocol
                            ),
                    }}
                />
            </div>
        </div>
    );
}

function InvestigationCard({
    label,
    headline,
    detail,
    to,
    highlighted = false,
}: {
    label: string;
    headline: string;
    detail: string;
    to: string;
    highlighted?: boolean;
}) {
    return (
        <Link
            to={to}
            className={`overview-investigation ${
                highlighted
                    ? "overview-investigation--highlighted"
                    : ""
            }`}
        >
            <div>
                <p className="overview-investigation__label">
                    {label}
                </p>

                <p className="overview-investigation__headline">
                    {headline}
                </p>

                <p className="overview-investigation__detail">
                    {detail}
                </p>
            </div>

            <ArrowRight
                size={19}
                strokeWidth={1.7}
                className="overview-investigation__arrow"
            />
        </Link>
    );
}

/* ================================================================
   HELPERS
   ================================================================ */

function buildSummaryHeadline(
    dominantProtocol?: string
) {
    const normalized =
        dominantProtocol?.toUpperCase();

    if (
        normalized === "HTTPS" ||
        normalized === "TLS"
    ) {
        return "Most observed packets were associated with HTTPS ports.";
    }

    if (dominantProtocol) {
        return `Most observed packets carried the ${dominantProtocol} label.`;
    }

    return "The capture was organized into a readable investigation summary.";
}

function formatRiskLabel(
    label: string,
    detail: string
) {
    if (
        label === "Labels needing review" &&
        detail.includes("Unknown")
    ) {
        return "Unknown protocol traffic";
    }

    if (label === "Port variety") {
        return "Broad destination-port spread";
    }

    return label;
}

function getProtocolColor(
    protocol: string
) {
    const normalized =
        protocol.toUpperCase();

    if (
        normalized === "HTTPS" ||
        normalized === "TLS"
    ) {
        return "linear-gradient(90deg, #7c3aed, #9b5cff)";
    }

    if (normalized === "DNS") {
        return "linear-gradient(90deg, #08b9d5, #22d3ee)";
    }

    if (normalized === "UNKNOWN") {
        return "linear-gradient(90deg, #f43f5e, #fb7185)";
    }

    if (normalized === "OTHER") {
        return "linear-gradient(90deg, #f59e0b, #fbbf24)";
    }

    return "linear-gradient(90deg, #f59e0b, #fbbf24)";
}

function Notice({
    tone,
    children,
}: {
    tone: "info" | "danger";
    children: ReactNode;
}) {
    return (
        <div
            className={`empty-notice empty-notice--${tone}`}
        >
            {children}
        </div>
    );
}