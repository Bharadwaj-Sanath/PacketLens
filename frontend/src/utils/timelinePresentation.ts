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

    if (protocol === "ICMP") {
        return (
            `ICMP traffic between ${event.source_ip} ` +
            `and ${event.destination_ip}`
        );
    }

    return `${protocol} traffic`;
}
