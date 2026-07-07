import {
    useMemo,
    type ReactNode,
} from "react";
import {
    Download,
    Printer,
} from "lucide-react";

import PageState from "../components/common/PageState";
import { useCaptureData } from "../hooks/useCaptureData";
import type {
    Conversation,
    Device,
    UploadResponse,
} from "../types/analysis";
import {
    explainConversation,
    formatConversationPair,
    getConversationStatus,
    getMostActiveDevices,
} from "../utils/captureInsights";
import {
    buildDashboardAssessment,
    type ReviewObservation,
} from "../utils/dashboardInsights";
import {
    formatBytes,
    formatCount,
    formatDuration,
    formatNumber,
} from "../utils/format";

import "./ReportsPage.css";

type ReportFinding = {
    title: string;
    detail: string;
};

export default function ReportsPage() {
    const {
        analysis,
        devices,
        conversations,
        reconstruction,
        reconstructedEvents,
        story,
        timeline,
    } = useCaptureData();

    const generatedAt = useMemo(
        () => new Date(),
        []
    );

    if (!analysis) {
        return (
            <PageState title="Upload a capture first">
                Reports are generated from the
                latest analyzed capture.
            </PageState>
        );
    }

    const deviceList =
        devices.data ?? analysis.devices;

    const conversationList =
        conversations.data ??
        analysis.conversations;

    const reconstructionSummary =
        reconstruction.data ?? analysis.reconstruction;

    const reconstructedEventList =
        reconstructedEvents.data ?? analysis.events;

    const storyEvents =
        story.data ?? analysis.story;

    const timelineEvents =
        timeline.data ?? analysis.timeline;

    const completeData: UploadResponse = {
        ...analysis,
        devices: deviceList,
        conversations:
            conversationList,
        reconstruction: reconstructionSummary,
        events: reconstructedEventList,
        story: storyEvents,
        timeline: timelineEvents,
    };

    const assessment =
        buildDashboardAssessment(
            completeData
        );

    const protocols = Object.entries(
        analysis.analysis
            .protocol_distribution
    ).sort((a, b) => b[1] - a[1]);

    const dominantProtocol =
        protocols[0];

    const mostActiveDevices = getMostActiveDevices(deviceList);

    const largestConversation =
        findLargestConversation(
            conversationList
        );

    const unknownPackets =
        findProtocolCount(
            protocols,
            "Unknown"
        );

    const findings =
        buildReportFindings({
            dominantProtocol,
            mostActiveDevices,
            largestConversation,
            conversationList,
            unknownPackets,
            unsupportedFrames: analysis.processing.unsupported_frames,
        });

    const displayedObservations = assessment.observations;

    const report = {
        schema_version: "packetlens-report-0.2.0",
        filename: analysis.filename,
        generated_at: generatedAt.toISOString(),
        analysis_status: assessment.verdict,
        observations: assessment.observations,
        processing: analysis.processing,
        capture_summary: analysis.capture_summary,
        protocol_distribution:
            analysis.analysis.protocol_distribution,
        findings,
        reconstruction: reconstructionSummary,
        reconstructed_events: reconstructedEventList,
        endpoints: [...deviceList].sort(compareDevicesByActivity),
        flows: [...conversationList]
            .sort((a, b) => b.total_bytes - a.total_bytes)
            .map((conversation) => ({
                ...conversation,
                status: getConversationStatus(conversation),
                explanation: explainConversation(conversation),
            })),
        story: storyEvents,
        timeline: timelineEvents,
    };

    function exportJson() {
        const blob = new Blob(
            [
                JSON.stringify(
                    report,
                    null,
                    2
                ),
            ],
            {
                type: "application/json",
            }
        );

        const url =
            URL.createObjectURL(blob);

        const link =
            document.createElement("a");

        link.href = url;

        link.download =
            `${report.filename.replace(
                /\W+/g,
                "-"
            )}-packetlens-report.json`;

        document.body.appendChild(
            link
        );

        link.click();
        link.remove();

        URL.revokeObjectURL(url);
    }

    return (
        <div className="report-page">
            <section className="report-page__toolbar">
                <div>
                    <p className="report-page__kicker">
                        EXPORTABLE INTELLIGENCE
                    </p>

                    <h1 className="report-page__title">
                        Report
                    </h1>

                    <p className="report-page__description">
                        A document view prepared
                        for print, JSON export,
                        and browser PDF output.
                    </p>
                </div>

                <div className="report-page__actions">
                    <button
                        type="button"
                        onClick={exportJson}
                        className="report-action report-action--secondary"
                    >
                        <Download
                            size={16}
                            strokeWidth={1.8}
                        />

                        Export JSON
                    </button>

                    <button
                        type="button"
                        onClick={() =>
                            window.print()
                        }
                        className="report-action report-action--primary"
                    >
                        <Printer
                            size={16}
                            strokeWidth={1.8}
                        />

                        Print report
                    </button>
                </div>
            </section>

            <article className="report-document">
                <header className="report-document__header">
                    <p className="report-document__eyebrow">
                        PACKETLENS ANALYSIS REPORT
                    </p>

                    <div className="report-document__identity">
                        <h2>
                            {analysis.filename}
                        </h2>

                        <p>
                            Analysis status: {assessment.verdict}
                        </p>
                    </div>

                    <p className="report-document__generated">
                        Generated{" "}
                        {generatedAt.toLocaleString()}
                    </p>
                </header>

                <ReportSection title="Executive Summary">
                    <p>
                        PacketLens read{" "}
                        {formatCount(
                            analysis.capture_summary.total_frames,
                            "frame"
                        )}{" "}
                        and analyzed{" "}
                        {formatCount(
                            analysis.capture_summary.total_packets,
                            "network packet"
                        )}{" "}
                        involving{" "}
                        {formatCount(
                            deviceList.length,
                            "address entity",
                            "address entities"
                        )}{" "}
                        over{" "}
                        {formatDuration(
                            analysis
                                .capture_summary
                                .capture_duration
                        )}
                        . The capture includes{" "}
                        {formatCount(
                            conversationList.length,
                            "reconstructed flow"
                        )}{" "}
                        and{" "}
                        {formatCount(
                            protocols.length,
                            "primary traffic classification"
                        )}.
                    </p>

                    <p>
                        Review observations are based on transparent, limited rules. PacketLens does not determine whether a capture is malicious.
                    </p>
                </ReportSection>

                <ReportSection title="Capture Statistics">
                    <div className="report-metrics">
                        <ReportMetric
                            label="Frames read / analyzed"
                            value={`${formatNumber(
                                analysis.capture_summary.total_frames
                            )} / ${formatNumber(
                                analysis.capture_summary.total_packets
                            )}`}
                        />

                        <ReportMetric
                            label="Duration"
                            value={formatDuration(
                                analysis
                                    .capture_summary
                                    .capture_duration
                            )}
                        />

                        <ReportMetric
                            label="Address entities"
                            value={formatNumber(
                                deviceList.length
                            )}
                        />

                        <ReportMetric
                            label="Flows"
                            value={formatNumber(
                                conversationList.length
                            )}
                        />

                        <ReportMetric
                            label="Captured / analyzed bytes"
                            value={`${formatBytes(
                                analysis.capture_summary.total_bytes
                            )} / ${formatBytes(
                                analysis.capture_summary.analyzed_bytes
                            )}`}
                        />
                    </div>
                </ReportSection>

                <div className="report-document__columns">
                    <ReportSection title="Key Findings">
                        <div className="report-findings">
                            {findings.map(
                                (finding) => (
                                    <ReportFindingRow
                                        key={
                                            finding.title
                                        }
                                        finding={
                                            finding
                                        }
                                    />
                                )
                            )}
                        </div>
                    </ReportSection>

                    <ReportSection title="Review Observations">
                        <div className="report-risks">
                            {displayedObservations.map((item) => (
                                <ReportObservationRow
                                    key={item.label}
                                    item={item}
                                />
                            ))}
                        </div>
                    </ReportSection>
                </div>

                <ReportSection title="Appendix">
                    <p>
                        Generated from parsed
                        backend responses and
                        transparent review rules. Export JSON
                        for machine-readable
                        review.
                    </p>
                </ReportSection>
            </article>
        </div>
    );
}

function ReportSection({
    title,
    children,
}: {
    title: string;
    children: ReactNode;
}) {
    return (
        <section className="report-section">
            <h3>{title}</h3>

            <div className="report-section__content">
                {children}
            </div>
        </section>
    );
}

function ReportMetric({
    label,
    value,
}: {
    label: string;
    value: string;
}) {
    return (
        <div className="report-metric">
            <p>{label}</p>
            <strong>{value}</strong>
        </div>
    );
}

function ReportFindingRow({
    finding,
}: {
    finding: ReportFinding;
}) {
    return (
        <div className="report-finding">
            <h4>{finding.title}</h4>
            <p>{finding.detail}</p>
        </div>
    );
}

function ReportObservationRow({
    item,
}: {
    item: ReviewObservation;
}) {
    return (
        <div className="report-risk">
            <div>
                <h4>{item.label}</h4>
                <p>{item.detail}</p>
            </div>

            <span>{item.tone === "review" ? "Review" : "Observed"}</span>
        </div>
    );
}

function buildReportFindings({
    dominantProtocol,
    mostActiveDevices,
    largestConversation,
    conversationList,
    unknownPackets,
    unsupportedFrames,
}: {
    dominantProtocol:
        | [string, number]
        | undefined;

    mostActiveDevices: Device[];

    largestConversation:
        | Conversation
        | undefined;

    conversationList: Conversation[];

    unknownPackets: number;
    unsupportedFrames: number;
}): ReportFinding[] {
    const findings: ReportFinding[] =
        [];

    if (dominantProtocol) {
        findings.push({
            title: "Primary traffic classification",

            detail:
                dominantProtocol[0] === "CMP over HTTP"
                    ? `${formatCount(
                          dominantProtocol[1],
                          "analyzed packet"
                      )} belonged to a flow classified as CMP over HTTP.`
                    : `${dominantProtocol[0]} accounts for ${formatCount(
                          dominantProtocol[1],
                          "analyzed packet"
                      )}.`,
        });
    }

    if (mostActiveDevices.length === 1) {
        findings.push({
            title: "Most active analyzed address",
            detail: `${mostActiveDevices[0].ip_address} appeared in ${formatCount(
                mostActiveDevices[0].packets_observed,
                "packet"
            )}.`,
        });
    } else if (mostActiveDevices.length > 1) {
        findings.push({
            title: "Joint most active addresses",
            detail: `${mostActiveDevices
                .slice(0, 3)
                .map((device) => device.ip_address)
                .join(", ")} each appeared in ${formatCount(
                mostActiveDevices[0].packets_observed,
                "packet"
            )}.`,
        });
    }

    if (largestConversation) {
        findings.push({
            title:
                conversationList.length === 1
                    ? "Only observed flow"
                    : "Largest analyzed flow",
            detail: `${formatConversationPair(
                largestConversation
            )} accounted for ${formatBytes(
                largestConversation.total_bytes
            )}.`,
        });
    }

    if (unknownPackets > 0) {
        findings.push({
            title: "Unclassified traffic",
            detail: `${formatCount(
                unknownPackets,
                "packet"
            )} could not be classified.`,
        });
    }

    if (unsupportedFrames > 0) {
        findings.push({
            title: "Unsupported frames",
            detail: `${formatCount(
                unsupportedFrames,
                "frame"
            )} were preserved in capture totals but not decoded into address, flow, classification, or timeline records.`,
        });
    }

    if (unknownPackets === 0 && unsupportedFrames === 0) {
        findings.push({
            title: "Analysis coverage",
            detail: "PacketLens produced an analysis record for every processed frame.",
        });
    }

    return findings;
}

function compareDevicesByActivity(
    a: Device,
    b: Device
) {
    return (
        b.packets_observed - a.packets_observed
    );
}

function findLargestConversation(
    conversations: Conversation[]
) {
    return [...conversations].sort(
        (a, b) =>
            b.total_bytes -
            a.total_bytes
    )[0];
}

function findProtocolCount(
    protocols: [string, number][],
    wantedProtocol: string
) {
    return (
        protocols.find(
            ([protocol]) =>
                protocol.toLowerCase() ===
                wantedProtocol.toLowerCase()
        )?.[1] ?? 0
    );
}
