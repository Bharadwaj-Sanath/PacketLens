import type {
    Conversation,
    Device,
    TimelineEvent,
    UploadResponse,
} from "../types/analysis";
import { formatBytes, formatDuration, formatNumber } from "./format";
import {
    getTimelineEventDescription,
    getTimelineEventTitle,
} from "./timelinePresentation";

const ATTENTION_PROTOCOLS = new Set([
    "TELNET",
    "FTP",
    "FTP-DATA",
    "SMB",
    "RDP",
    "VNC",
    "Unknown",
]);

export type ConversationStatus =
    | "Routine"
    | "Review"
    | "High volume";

function formatProtocolAssociation(protocol: string): string {
    const normalized = protocol || "Unknown";

    if (["TCP", "UDP", "IP", "ICMP"].includes(normalized)) {
        return normalized;
    }

    return `${normalized}-associated`;
}

export function explainConversation(conversation: Conversation): string {
    const source = formatEndpoint(
        conversation.source_ip,
        conversation.source_port
    );
    const destination = formatEndpoint(
        conversation.destination_ip,
        conversation.destination_port
    );

    return `${formatProtocolAssociation(
        conversation.protocol
    )} traffic was observed between ${source} and ${destination}, totaling ${formatNumber(
        conversation.packet_count
    )} packets and ${formatBytes(
        conversation.total_bytes
    )} across ${formatDuration(conversation.duration)}.`;
}

export function getConversationStatus(
    conversation: Conversation
): ConversationStatus {
    if (ATTENTION_PROTOCOLS.has(conversation.protocol)) {
        return "Review";
    }

    if (conversation.packet_count >= 1000) {
        return "High volume";
    }

    return "Routine";
}

export function getFirstObservedDirection(
    conversation: Conversation
): string {
    return `${formatEndpoint(
        conversation.source_ip,
        conversation.source_port
    )} → ${formatEndpoint(
        conversation.destination_ip,
        conversation.destination_port
    )}`;
}

export function formatEndpoint(ip: string, port: number | null): string {
    return port === null ? ip : `${ip}:${port}`;
}

export type TimelineGroup = {
    label: string;
    start: number;
    end: number;
    events: TimelineEvent[];
    protocols: string[];
};

export function groupTimelineEvents(
    events: TimelineEvent[],
    bucketSeconds = 30
): TimelineGroup[] {
    if (events.length === 0) {
        return [];
    }

    const sortedEvents = [...events].sort(
        (a, b) => a.timestamp - b.timestamp
    );
    const firstTimestamp = sortedEvents[0].timestamp;
    const groups = new Map<number, TimelineEvent[]>();

    for (const event of sortedEvents) {
        const bucket = Math.floor(
            (event.timestamp - firstTimestamp) / bucketSeconds
        );
        const current = groups.get(bucket) ?? [];
        current.push(event);
        groups.set(bucket, current);
    }

    return [...groups.entries()].map(([bucket, groupEvents]) => {
        const start = firstTimestamp + bucket * bucketSeconds;
        const end = start + bucketSeconds;

        return {
            label: `${formatDuration(start - firstTimestamp)} - ${formatDuration(
                end - firstTimestamp
            )}`,
            start,
            end,
            events: groupEvents,
            protocols: [
                ...new Set(groupEvents.map((event) => event.protocol)),
            ].sort(),
        };
    });
}

export function buildNetworkNarrative({
    analysis,
    devices,
    conversations,
    timeline,
}: {
    analysis: UploadResponse;
    devices: Device[];
    conversations: Conversation[];
    timeline: TimelineEvent[];
}): string[] {
    const protocols = Object.entries(
        analysis.analysis.protocol_distribution
    ).sort((a, b) => b[1] - a[1]);
    const topProtocol = protocols[0];
    const topDevice = devices[0];
    const largestConversation = [...conversations].sort(
        (a, b) => b.total_bytes - a.total_bytes
    )[0];
    const firstEvent = [...timeline].sort(
        (a, b) => a.timestamp - b.timestamp
    )[0];
    const notableProtocols = protocols
        .filter(([protocol]) => ATTENTION_PROTOCOLS.has(protocol))
        .map(([protocol]) => protocol);

    const paragraphs = [
        `PacketLens reviewed ${formatNumber(
            analysis.capture_summary.total_packets
        )} packets from ${formatNumber(
            analysis.capture_summary.unique_devices
        )} devices over ${formatDuration(
            analysis.capture_summary.capture_duration
        )}. The capture shows ${formatNumber(
            conversations.length
        )} reconstructed conversations across ${formatNumber(
            protocols.length
        )} port-associated or transport labels.`,
    ];

    if (topProtocol) {
        paragraphs.push(
            `${topProtocol[0]} was the dominant label with ${formatNumber(
                topProtocol[1]
            )} packets, which shaped most of the observed traffic.`
        );
    }

    if (topDevice) {
        paragraphs.push(
            `${topDevice.ip_address} was the most active observed endpoint, sending and receiving ${formatNumber(
                topDevice.packets_sent + topDevice.packets_received
            )} packets and ${formatBytes(
                topDevice.bytes_sent + topDevice.bytes_received
            )} of endpoint activity.`
        );
    }

    if (largestConversation) {
        paragraphs.push(
            `The largest observed conversation was between ${formatEndpoint(
                largestConversation.source_ip,
                largestConversation.source_port
            )} and ${formatEndpoint(
                largestConversation.destination_ip,
                largestConversation.destination_port
            )}, totaling ${formatBytes(
                largestConversation.total_bytes
            )} of ${formatProtocolAssociation(
                largestConversation.protocol
            )} traffic.`
        );
    }

    if (firstEvent) {
        paragraphs.push(
            `The timeline begins with ${getTimelineEventTitle(
                firstEvent
            )}: ${getTimelineEventDescription(
                firstEvent
            )}. Later events continue chronologically so the capture can be reviewed as a sequence rather than a packet dump.`
        );
    }

    paragraphs.push(
        notableProtocols.length > 0
            ? `Configured review labels were observed: ${notableProtocols.join(
                  ", "
              )}. Port association alone does not prove the named application protocol or malicious activity.`
            : "No configured review labels were prominent in the port-associated and transport distribution."
    );

    return paragraphs;
}
