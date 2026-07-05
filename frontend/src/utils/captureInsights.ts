import type {
    Conversation,
    Device,
    TimelineEvent,
    UploadResponse,
} from "../types/analysis";
import { formatBytes, formatDuration, formatNumber } from "./format";

const ATTENTION_PROTOCOLS = new Set([
    "TELNET",
    "FTP",
    "FTP-DATA",
    "SMB",
    "RDP",
    "VNC",
    "Unknown",
]);

export function explainConversation(conversation: Conversation): string {
    const source = formatEndpoint(
        conversation.source_ip,
        conversation.source_port
    );
    const destination = formatEndpoint(
        conversation.destination_ip,
        conversation.destination_port
    );

    return `${source} communicated with ${destination} over ${conversation.protocol}, exchanging ${formatNumber(
        conversation.packet_count
    )} packets and ${formatBytes(conversation.total_bytes)} over ${formatDuration(
        conversation.duration
    )}.`;
}

export function getConversationHealth(
    conversation: Conversation
): "Healthy" | "Review" | "Noisy" {
    if (ATTENTION_PROTOCOLS.has(conversation.protocol)) {
        return "Review";
    }

    if (conversation.packet_count >= 1000) {
        return "Noisy";
    }

    return "Healthy";
}

export function getConversationDirection(
    conversation: Conversation,
    devices: Device[]
): string {
    const source = devices.find(
        (device) => device.ip_address === conversation.source_ip
    );
    const destination = devices.find(
        (device) => device.ip_address === conversation.destination_ip
    );

    if (!source || !destination) {
        return "Observed";
    }

    const sourceTraffic = source.packets_sent + source.packets_received;
    const destinationTraffic =
        destination.packets_sent + destination.packets_received;

    return sourceTraffic >= destinationTraffic
        ? "Primary to secondary"
        : "Secondary response";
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
        )} protocols.`,
    ];

    if (topProtocol) {
        paragraphs.push(
            `${topProtocol[0]} was the dominant protocol with ${formatNumber(
                topProtocol[1]
            )} packets, which shaped most of the observed traffic.`
        );
    }

    if (topDevice) {
        paragraphs.push(
            `${topDevice.ip_address} was the most active device, sending and receiving ${formatNumber(
                topDevice.packets_sent + topDevice.packets_received
            )} packets and ${formatBytes(
                topDevice.bytes_sent + topDevice.bytes_received
            )} of traffic.`
        );
    }

    if (largestConversation) {
        paragraphs.push(
            `The largest conversation was ${formatEndpoint(
                largestConversation.source_ip,
                largestConversation.source_port
            )} to ${formatEndpoint(
                largestConversation.destination_ip,
                largestConversation.destination_port
            )}, moving ${formatBytes(
                largestConversation.total_bytes
            )} over ${largestConversation.protocol}.`
        );
    }

    if (firstEvent) {
        paragraphs.push(
            `The timeline begins with ${firstEvent.event}: ${firstEvent.description}. Later events continue chronologically so the capture can be reviewed as a sequence rather than a packet dump.`
        );
    }

    paragraphs.push(
        notableProtocols.length > 0
            ? `Protocols worth review were observed: ${notableProtocols.join(
                  ", "
              )}.`
            : "No high-attention plaintext or administrative protocols were prominent in the parsed protocol distribution."
    );

    return paragraphs;
}
