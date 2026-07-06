import type { UploadResponse } from "../types/analysis";
import {
    formatConversationPair,
    getConversationStatus,
    getMostActiveDevices,
} from "./captureInsights";
import {
    formatBytes,
    formatCount,
    formatDuration,
    formatNumber,
} from "./format";

const REVIEW_PROTOCOLS = new Set([
    "TELNET-associated",
    "FTP-associated",
    "FTP-DATA-associated",
    "SMB-associated",
    "RDP-associated",
    "VNC-associated",
    "Unknown",
]);

export type DashboardInsight = {
    title: string;
    detail: string;
    tone: "cyan" | "purple" | "crimson" | "slate";
};

export type ReviewObservation = {
    label: string;
    detail: string;
    tone: "neutral" | "review";
};

export type DashboardAssessment = {
    verdict: string;
    statusLabel: string;
    summary: string;
    findings: DashboardInsight[];
    observations: ReviewObservation[];
};

export function buildDashboardAssessment(
    data: UploadResponse
): DashboardAssessment {
    const protocols = Object.entries(
        data.analysis.protocol_distribution
    ).sort((a, b) => b[1] - a[1]);
    const topProtocol = protocols[0];
    const topEndpoints = getMostActiveDevices(data.devices);
    const topConversation = [...data.conversations].sort(
        (a, b) => b.total_bytes - a.total_bytes
    )[0];
    const unknownPackets =
        data.analysis.protocol_distribution.Unknown ?? 0;
    const reviewLabels = protocols.filter(([protocol]) =>
        REVIEW_PROTOCOLS.has(protocol)
    );
    const unsupportedFrames = data.processing.unsupported_frames;
    const arpPackets = data.analysis.protocol_distribution.ARP ?? 0;
    const highPacketCountFlows = data.conversations.filter(
        (conversation) =>
            getConversationStatus(conversation) === "High packet count"
    );

    const findings: DashboardInsight[] = [];

    if (topProtocol) {
        const share =
            (topProtocol[1] /
                Math.max(data.capture_summary.total_packets, 1)) *
            100;
        findings.push({
            title: "Primary traffic classification",
            detail:
                topProtocol[0] === "CMP over HTTP"
                    ? `${formatCount(
                          topProtocol[1],
                          "analyzed packet"
                      )} (${share.toFixed(
                          1
                      )}%) belonged to a flow classified as CMP over HTTP.`
                    : `${topProtocol[0]} accounts for ${formatCount(
                          topProtocol[1],
                          "analyzed packet"
                      )} (${share.toFixed(1)}% of analyzed packets).`,
            tone: "cyan",
        });
    }

    if (topEndpoints.length === 1) {
        findings.push({
            title: "Most active analyzed address",
            detail: `${topEndpoints[0].ip_address} appeared in ${formatCount(
                topEndpoints[0].packets_observed,
                "analyzed packet"
            )}.`,
            tone: "purple",
        });
    } else if (topEndpoints.length > 1) {
        findings.push({
            title: "Joint most active addresses",
            detail: `${topEndpoints
                .slice(0, 3)
                .map((endpoint) => endpoint.ip_address)
                .join(", ")} each appeared in ${formatCount(
                topEndpoints[0].packets_observed,
                "analyzed packet"
            )}.`,
            tone: "purple",
        });
    }

    if (topConversation) {
        findings.push({
            title:
                data.conversations.length === 1
                    ? "Only observed flow"
                    : "Largest analyzed flow",
            detail: `${formatConversationPair(
                topConversation
            )} accounted for ${formatBytes(
                topConversation.total_bytes
            )}.`,
            tone: "slate",
        });
    }

    if (unsupportedFrames > 0) {
        findings.push({
            title: "Analysis coverage",
            detail: `${formatCount(
                unsupportedFrames,
                "processed frame"
            )} were preserved in capture totals but not decoded into endpoint or flow activity.`,
            tone: "crimson",
        });
    }

    const observations: ReviewObservation[] = [];

    if (data.processing.is_partial) {
        const limit =
            data.processing.limit_reason === "frame_limit"
                ? `${formatNumber(data.processing.max_frames)}-frame limit`
                : `${formatNumber(data.processing.max_seconds)}-second processing limit`;
        observations.push({
            label: "Partial analysis",
            detail: `PacketLens stopped at the ${limit}. Findings describe only the frames read before that limit.`,
            tone: "neutral",
        });
    }

    if (unknownPackets > 0) {
        observations.push({
            label: "Unclassified analyzed traffic",
            detail: `${formatCount(
                unknownPackets,
                "packet"
            )} could not be assigned a transport or application classification.`,
            tone: "review",
        });
    }

    if (reviewLabels.length > 0) {
        observations.push({
            label: "Port-associated labels worth reviewing",
            detail: reviewLabels
                .map(([protocol, count]) =>
                    `${protocol} (${formatNumber(count)})`
                )
                .join(", "),
            tone: "review",
        });
    }

    if (arpPackets >= 100 && data.capture_summary.unique_endpoints >= 50) {
        observations.push({
            label: "Broad ARP activity",
            detail: `${formatCount(
                arpPackets,
                "ARP packet"
            )} referenced ${formatCount(
                data.capture_summary.unique_endpoints,
                "IP address",
                "IP addresses"
            )}. This can indicate discovery activity, but the capture alone does not establish intent.`,
            tone: "review",
        });
    }

    if (highPacketCountFlows.length > 0) {
        observations.push({
            label: "High packet count",
            detail: `${formatCount(
                highPacketCountFlows.length,
                "flow"
            )} met the current threshold of 1,000 packets. This is an informational threshold, not a security verdict.`,
            tone: "neutral",
        });
    }

    if (unsupportedFrames > 0) {
        const coverage =
            (data.capture_summary.total_packets /
                Math.max(data.capture_summary.total_frames, 1)) *
            100;
        observations.push({
            label: "Partial protocol coverage",
            detail: `${formatNumber(
                data.capture_summary.total_packets
            )} of ${formatNumber(
                data.capture_summary.total_frames
            )} frames produced analysis records (${coverage.toFixed(
                1
            )}% coverage). Unsupported frames may contain additional addresses and flows.`,
            tone: "neutral",
        });
    }

    if (observations.length === 0) {
        observations.push({
            label: "No specific security pattern detected",
            detail: "The current transparent rules did not identify a specific security pattern. PacketLens does not determine whether traffic is malicious.",
            tone: "neutral",
        });
    }

    const needsReview = observations.some(
        (observation) => observation.tone === "review"
    );
    const coverageIncomplete = unsupportedFrames > 0;

    return {
        verdict: needsReview
            ? "Review suggested"
            : coverageIncomplete
              ? "Analysis coverage incomplete"
              : "No specific security pattern detected",
        statusLabel: needsReview
            ? "Review"
            : coverageIncomplete
              ? "Coverage"
              : "Observed",
        summary: `${formatNumber(
            data.capture_summary.total_packets
        )} analysis records from ${formatNumber(
            data.capture_summary.total_frames
        )} frames, covering ${formatNumber(
            data.capture_summary.unique_endpoints
        )} address entities over ${formatDuration(
            data.capture_summary.capture_duration
        )}.`,
        findings: findings.slice(0, 4),
        observations: observations.slice(0, 5),
    };
}
