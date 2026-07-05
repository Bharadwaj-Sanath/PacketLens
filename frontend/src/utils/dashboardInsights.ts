import type { UploadResponse } from "../types/analysis";
import { formatBytes, formatDuration, formatNumber } from "./format";

const REVIEW_PROTOCOLS = new Set([
    "TELNET",
    "FTP",
    "FTP-DATA",
    "SMB",
    "RDP",
    "VNC",
    "Unknown",
]);

export type DashboardInsight = {
    title: string;
    detail: string;
    tone: "cyan" | "purple" | "crimson" | "slate";
};

export type DashboardAssessment = {
    verdict: string;
    riskScore: number;
    riskLabel: string;
    summary: string;
    findings: DashboardInsight[];
    riskFactors: string[];
    riskContributions: {
        label: string;
        severity: "Low" | "Medium" | "High";
        points: number;
        detail: string;
    }[];
};

export function buildDashboardAssessment(
    data: UploadResponse
): DashboardAssessment {
    const protocols = Object.entries(
        data.analysis.protocol_distribution
    ).sort((a, b) => b[1] - a[1]);
    const totalPackets = data.capture_summary.total_packets;
    const reviewProtocols = protocols.filter(([protocol]) =>
        REVIEW_PROTOCOLS.has(protocol)
    );
    const unknownPackets =
        data.analysis.protocol_distribution.Unknown ?? 0;
    const icmpPackets = data.analysis.protocol_distribution.ICMP ?? 0;
    const reviewPackets = reviewProtocols.reduce(
        (total, [, count]) => total + count,
        0
    );
    const topProtocol = protocols[0];
    const topDevice = data.devices[0];
    const topConversation = [...data.conversations].sort(
        (a, b) => b.total_bytes - a.total_bytes
    )[0];

    const riskContributions: DashboardAssessment["riskContributions"] = [];
    let riskScore = 12;

    if (reviewProtocols.length > 0) {
        const points = Math.min(30, reviewProtocols.length * 10);
        riskScore += points;
        riskContributions.push({
            label: "Labels needing review",
            severity: points >= 20 ? "High" : "Medium",
            points,
            detail: `Port-associated labels: ${reviewProtocols
                .map(([protocol]) => protocol)
                .join(", ")}.`,
        });
    }

    const reviewVolumePoints = Math.min(
        20,
        Math.round((reviewPackets / Math.max(totalPackets, 1)) * 100)
    );
    if (reviewVolumePoints > 0) {
        riskScore += reviewVolumePoints;
        riskContributions.push({
            label: "Review traffic volume",
            severity: reviewVolumePoints >= 12 ? "High" : "Medium",
            points: reviewVolumePoints,
            detail: `${formatNumber(reviewPackets)} packets carry labels in the configured review set.`,
        });
    }

    if (unknownPackets > 0) {
        riskScore += 8;
        riskContributions.push({
            label: "Unknown protocol traffic",
            severity: "Medium",
            points: 8,
            detail: `${formatNumber(unknownPackets)} packets could not be classified.`,
        });
    }

    if (icmpPackets > 0) {
        riskScore += 4;
        riskContributions.push({
            label: "ICMP observed",
            severity: "Low",
            points: 4,
            detail: `${formatNumber(icmpPackets)} ICMP packets were present.`,
        });
    }
    riskScore = Math.min(100, riskScore);

    const riskLabel =
        riskScore >= 70 ? "Elevated" : riskScore >= 40 ? "Moderate" : "Low";
    const verdict =
        riskScore >= 70
            ? "Needs review"
            : riskScore >= 40
              ? "Worth a closer look"
              : "Looks routine";

    const findings: DashboardInsight[] = [];
    const riskFactors: string[] = [];

    if (topProtocol) {
        findings.push({
            title: "Dominant label",
            detail: `${topProtocol[0]} accounts for ${formatNumber(topProtocol[1])} packets.`,
            tone: "cyan",
        });

        if (topProtocol[0] === "DNS" && topProtocol[1] > totalPackets * 0.25) {
            riskFactors.push("High DNS-associated packet share");
        }

        if (topProtocol[0] === "HTTPS" && topProtocol[1] > totalPackets * 0.7) {
            riskFactors.push("High HTTPS-associated packet share");
        }
    }

    if (topDevice) {
        findings.push({
            title: "Most active device",
            detail: `${topDevice.ip_address} exchanged ${formatNumber(
                topDevice.packets_sent + topDevice.packets_received
            )} packets.`,
            tone: "purple",
        });
    }

    if (topConversation) {
        findings.push({
            title: "Largest conversation",
            detail: `${topConversation.source_ip} ↔ ${topConversation.destination_ip} accounted for ${formatBytes(
                topConversation.total_bytes
            )}.`,
            tone: "slate",
        });

        if (topConversation.total_bytes > 1_000_000) {
            riskFactors.push("Large observed conversation");
        }
    }

    if (reviewProtocols.length > 0) {
        findings.push({
            title: unknownPackets > 0 ? "Review item" : "Review labels",
            detail: unknownPackets > 0
                ? `${formatNumber(unknownPackets)} packets could not be classified.`
                : reviewProtocols.map(([protocol]) => protocol).slice(0, 3).join(", "),
            tone: "crimson",
        });

        riskFactors.push(
            `Review label${reviewProtocols.length > 1 ? "s" : ""}: ${reviewProtocols
                .map(([protocol]) => protocol)
                .slice(0, 3)
                .join(", ")}`
        );
    }

    if (unknownPackets > 0) {
        riskFactors.push("Unknown protocols present");
    }

    if (icmpPackets > 0) {
        riskFactors.push("ICMP traffic observed");
    }

    if (riskFactors.length === 0) {
        riskFactors.push("Mostly recognizable traffic patterns");
    }

    if (riskContributions.length === 0) {
        riskContributions.push({
            label: "Baseline review",
            severity: "Low",
            points: 12,
            detail: "Default baseline used because no strong review signals were found.",
        });
    }

    return {
        verdict,
        riskScore,
        riskLabel,
        summary: `${formatNumber(totalPackets)} packets across ${formatNumber(
            data.capture_summary.unique_devices
        )} devices over ${formatDuration(data.capture_summary.capture_duration)}.`,
        findings: findings.slice(0, 4),
        riskFactors: riskFactors.slice(0, 5),
        riskContributions: riskContributions.slice(0, 5),
    };
}
