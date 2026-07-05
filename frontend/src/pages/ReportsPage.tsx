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
    getConversationHealth,
} from "../utils/captureInsights";
import {
    buildDashboardAssessment,
    type DashboardAssessment,
} from "../utils/dashboardInsights";
import {
    formatBytes,
    formatDuration,
    formatNumber,
} from "../utils/format";

import "./ReportsPage.css";

type ReportFinding = {
    title: string;
    detail: string;
};

type RiskContribution =
    DashboardAssessment["riskContributions"][number];

export default function ReportsPage() {
    const {
        analysis,
        devices,
        conversations,
        timeline,
    } = useCaptureData();

    const generatedAt = useMemo(
        () => new Date(),
        [analysis?.filename]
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

    const timelineEvents =
        timeline.data ?? analysis.timeline;

    const completeData: UploadResponse = {
        ...analysis,
        devices: deviceList,
        conversations:
            conversationList,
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

    const mostActiveDevice =
        findMostActiveDevice(
            deviceList
        );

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
            mostActiveDevice,
            largestConversation,
            unknownPackets,
        });

    const displayedRiskContributions =
        buildDisplayedRiskContributions(
            assessment,
            unknownPackets
        );

    const report = {
        filename:
            analysis.filename,

        generated_at:
            generatedAt.toISOString(),

        verdict:
            assessment.verdict,

        risk_score:
            assessment.riskScore,

        risk_label:
            assessment.riskLabel,

        risk_contributions:
            assessment.riskContributions,

        capture_summary:
            analysis.capture_summary,

        protocol_distribution:
            analysis.analysis
                .protocol_distribution,

        findings,

        top_devices: [
            ...deviceList,
        ]
            .sort(
                compareDevicesByActivity
            )
            .slice(0, 10),

        top_conversations: [
            ...conversationList,
        ]
            .sort(
                (a, b) =>
                    b.total_bytes -
                    a.total_bytes
            )
            .slice(0, 10)
            .map(
                (conversation) => ({
                    ...conversation,

                    health:
                        getConversationHealth(
                            conversation
                        ),

                    explanation:
                        explainConversation(
                            conversation
                        ),
                })
            ),

        timeline_preview:
            timelineEvents.slice(
                0,
                25
            ),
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
                        and future PDF output.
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
                            Verdict:{" "}
                            {
                                assessment.verdict
                            }{" "}
                            · Risk{" "}
                            {
                                assessment.riskScore
                            }
                            /100
                        </p>
                    </div>

                    <p className="report-document__generated">
                        Generated{" "}
                        {generatedAt.toLocaleString()}
                    </p>
                </header>

                <ReportSection title="Executive Summary">
                    <p>
                        PacketLens reviewed{" "}
                        {formatNumber(
                            analysis
                                .capture_summary
                                .total_packets
                        )}{" "}
                        packets from{" "}
                        {formatNumber(
                            deviceList.length
                        )}{" "}
                        devices over{" "}
                        {formatDuration(
                            analysis
                                .capture_summary
                                .capture_duration
                        )}
                        . The capture includes{" "}
                        {formatNumber(
                            conversationList.length
                        )}{" "}
                        reconstructed conversations
                        and{" "}
                        {formatNumber(
                            protocols.length
                        )}{" "}
                        observed protocols.
                    </p>

                    <p>
                        The risk score is a
                        heuristic triage aid, not
                        a malware verdict.
                    </p>
                </ReportSection>

                <ReportSection title="Capture Statistics">
                    <div className="report-metrics">
                        <ReportMetric
                            label="Packets"
                            value={formatNumber(
                                analysis
                                    .capture_summary
                                    .total_packets
                            )}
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
                            label="Devices"
                            value={formatNumber(
                                deviceList.length
                            )}
                        />

                        <ReportMetric
                            label="Connections"
                            value={formatNumber(
                                conversationList.length
                            )}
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

                    <ReportSection title="Risk Explanation">
                        <div className="report-risks">
                            {displayedRiskContributions.map(
                                (item) => (
                                    <ReportRiskRow
                                        key={`${item.label}-${item.points}`}
                                        item={item}
                                    />
                                )
                            )}
                        </div>
                    </ReportSection>
                </div>

                <ReportSection title="Appendix">
                    <p>
                        Generated from parsed
                        backend responses and
                        transparent frontend
                        heuristics. Export JSON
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

function ReportRiskRow({
    item,
}: {
    item: RiskContribution;
}) {
    return (
        <div className="report-risk">
            <div>
                <h4>{item.label}</h4>
                <p>{item.detail}</p>
            </div>

            <span>
                +{item.points} ·{" "}
                {item.severity}
            </span>
        </div>
    );
}

function buildReportFindings({
    dominantProtocol,
    mostActiveDevice,
    largestConversation,
    unknownPackets,
}: {
    dominantProtocol:
        | [string, number]
        | undefined;

    mostActiveDevice:
        | Device
        | undefined;

    largestConversation:
        | Conversation
        | undefined;

    unknownPackets: number;
}): ReportFinding[] {
    const findings: ReportFinding[] =
        [];

    if (dominantProtocol) {
        findings.push({
            title:
                "Dominant protocol",

            detail: `${
                dominantProtocol[0]
            } accounts for ${formatNumber(
                dominantProtocol[1]
            )} packets.`,
        });
    }

    if (mostActiveDevice) {
        findings.push({
            title:
                "Most active device",

            detail: `${
                mostActiveDevice.ip_address
            } exchanged ${formatNumber(
                mostActiveDevice
                    .packets_sent +
                    mostActiveDevice
                        .packets_received
            )} packets.`,
        });
    }

    if (largestConversation) {
        findings.push({
            title:
                "Largest conversation",

            detail: `${
                largestConversation.source_ip
            } → ${
                largestConversation.destination_ip
            } moved ${formatBytes(
                largestConversation.total_bytes
            )}.`,
        });
    }

    findings.push({
        title:
            unknownPackets > 0
                ? "Review item"
                : "Review status",

        detail:
            unknownPackets > 0
                ? `${formatNumber(
                      unknownPackets
                  )} packets could not be classified.`
                : "No unclassified packets were observed.",
    });

    return findings;
}

function buildDisplayedRiskContributions(
    assessment: DashboardAssessment,
    unknownPackets: number
): RiskContribution[] {
    const contributions =
        assessment.riskContributions;

    const protocolReview =
        contributions.find(
            (item) =>
                item.label ===
                    "Protocols needing review" &&
                item.detail
                    .toLowerCase()
                    .includes("unknown")
        );

    const broadPortSpread =
        contributions.find(
            (item) =>
                item.label ===
                "Broad port spread"
        );

    const icmpObserved =
        contributions.find(
            (item) =>
                item.label ===
                "ICMP observed"
        );

    const selected:
        RiskContribution[] = [];

    if (protocolReview) {
        selected.push({
            ...protocolReview,

            label:
                "Unknown protocol traffic",

            detail: `${formatNumber(
                unknownPackets
            )} packets could not be classified.`,
        });
    }

    if (broadPortSpread) {
        selected.push(
            broadPortSpread
        );
    }

    if (icmpObserved) {
        selected.push(
            icmpObserved
        );
    }

    if (selected.length < 3) {
        for (const contribution of contributions) {
            const duplicate =
                selected.some(
                    (item) =>
                        item.label ===
                            contribution.label ||
                        (item.label ===
                            "Unknown protocol traffic" &&
                            contribution.label ===
                                "Protocols needing review")
                );

            if (!duplicate) {
                selected.push(
                    contribution
                );
            }

            if (
                selected.length >= 3
            ) {
                break;
            }
        }
    }

    return selected.slice(0, 3);
}

function findMostActiveDevice(
    devices: Device[]
) {
    return [...devices].sort(
        compareDevicesByActivity
    )[0];
}

function compareDevicesByActivity(
    a: Device,
    b: Device
) {
    return (
        b.packets_sent +
        b.packets_received -
        (a.packets_sent +
            a.packets_received)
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
