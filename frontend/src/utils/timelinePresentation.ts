import type { TimelineEvent } from "../types/analysis";

const ASSOCIATED_PROTOCOLS = new Set([
    "DNS",
    "HTTP",
    "HTTPS",
    "SSH",
]);

export function getTimelineEventTitle(event: TimelineEvent): string {
    const protocol = event.protocol || "Unknown";

    if (ASSOCIATED_PROTOCOLS.has(protocol)) {
        return `${protocol}-Associated Packet`;
    }

    if (protocol === "CMP over HTTP") {
        return "CMP-over-HTTP Flow Packet";
    }

    return protocol;
}

export function getTimelineEventDescription(event: TimelineEvent): string {
    const protocol = event.protocol || "Unknown";

    if (ASSOCIATED_PROTOCOLS.has(protocol)) {
        return (
            `${protocol}-associated packet from ${event.source_ip} ` +
            `to ${event.destination_ip}`
        );
    }

    if (protocol === "CMP over HTTP") {
        return (
            `Packet from ${event.source_ip} to ${event.destination_ip} ` +
            "in a flow classified as CMP over HTTP"
        );
    }

    if (protocol === "ICMP") {
        return (
            `ICMP traffic between ${event.source_ip} ` +
            `and ${event.destination_ip}`
        );
    }

    return `${protocol} traffic`;
}
