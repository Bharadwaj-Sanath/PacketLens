import type {
    Conversation,
    Device,
    TimelineEvent,
    UploadResponse,
} from "../types/analysis";
import {
    formatBytes,
    formatCount,
    formatDuration,
    formatNumber,
} from "./format";
import {
    getTimelineEventDescription,
    getTimelineEventTitle,
} from "./timelinePresentation";

const ATTENTION_PROTOCOLS = new Set([
    "TELNET-associated",
    "FTP-associated",
    "FTP-DATA-associated",
    "SMB-associated",
    "RDP-associated",
    "VNC-associated",
    "Unknown",
]);

export type ConversationStatus =
    | "No rule triggered"
    | "Review"
    | "High packet count";

function protocolPhrase(protocol: string): string {
    const normalized = protocol || "Unknown";

    if (normalized.endsWith("-associated")) {
        return `traffic associated with ${normalized.slice(0, -"-associated".length)}`;
    }

    if (normalized === "CMP over HTTP") {
        return "CMP carried over HTTP";
    }

    return `${normalized} traffic`;
}

export function explainConversation(conversation: Conversation): string {
    return `${protocolPhrase(conversation.protocol)} was observed in the ${conversation.directionality} flow ${formatConversationPair(
        conversation
    )}, totaling ${formatCount(
        conversation.packet_count,
        "packet"
    )} and ${formatBytes(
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
        return "High packet count";
    }

    return "No rule triggered";
}

export function getConversationArrow(
    conversation: Conversation
): "↔" | "→" {
    return conversation.directionality === "bidirectional" ? "↔" : "→";
}

export function formatConversationPair(
    conversation: Conversation
): string {
    return `${formatEndpoint(
        conversation.source_ip,
        conversation.source_port
    )} ${getConversationArrow(conversation)} ${formatEndpoint(
        conversation.destination_ip,
        conversation.destination_port
    )}`;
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
    if (port === null) {
        return ip;
    }

    return ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`;
}

export function getMostActiveDevices(devices: Device[]): Device[] {
    if (devices.length === 0) {
        return [];
    }

    const highestPacketCount = Math.max(
        ...devices.map((device) => device.packets_observed)
    );

    return devices
        .filter(
            (device) => device.packets_observed === highestPacketCount
        )
        .sort((a, b) => a.ip_address.localeCompare(b.ip_address));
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
    const topDevices = getMostActiveDevices(devices);
    const largestConversation = [...conversations].sort(
        (a, b) => b.total_bytes - a.total_bytes
    )[0];
    const firstEvent = [...timeline].sort(
        (a, b) => a.timestamp - b.timestamp
    )[0];
    const notableProtocols = protocols
        .filter(([protocol]) => ATTENTION_PROTOCOLS.has(protocol))
        .map(([protocol]) => protocol);
    const unsupportedFrames = analysis.processing.unsupported_frames;

    const paragraphs = [
        `PacketLens read ${formatCount(
            analysis.capture_summary.total_frames,
            "frame"
        )} and produced analysis records for ${formatCount(
            analysis.capture_summary.total_packets,
            "network packet"
        )}, identifying ${formatCount(
            analysis.capture_summary.unique_endpoints,
            "address entity"
        )} over ${formatDuration(
            analysis.capture_summary.capture_duration
        )}. The analyzed subset contains ${formatCount(
            conversations.length,
            "reconstructed flow"
        )} across ${formatCount(
            protocols.length,
            "primary traffic classification"
        )}.`,
    ];

    if (unsupportedFrames > 0) {
        paragraphs.push(
            `Analysis coverage is incomplete: ${formatNumber(
                unsupportedFrames
            )} of ${formatNumber(
                analysis.capture_summary.total_frames
            )} frames were preserved in capture totals but were not decoded into endpoint, flow, classification, or timeline records.`
        );
    }

    if (topProtocol) {
        paragraphs.push(
            topProtocol[0] === "CMP over HTTP"
                ? `${formatCount(
                      topProtocol[1],
                      "analyzed packet"
                  )} belonged to a flow classified as CMP over HTTP. Payload confirmation remains packet-specific.`
                : `${topProtocol[0]} accounted for ${formatCount(
                      topProtocol[1],
                      "analyzed packet"
                  )}. This is a primary classification; labels ending in “-associated” are based on transport-aware port evidence unless payload confirmation is available.`
        );
    }

    if (topDevices.length === 1) {
        const topDevice = topDevices[0];
        paragraphs.push(
            `${topDevice.ip_address} was the most active analyzed address, appearing in ${formatCount(
                topDevice.packets_observed,
                "packet"
            )}. Endpoint-associated totals overlap and should not be summed across addresses.`
        );
    } else if (topDevices.length > 1) {
        paragraphs.push(
            `${topDevices
                .slice(0, 3)
                .map((device) => device.ip_address)
                .join(", ")} were tied as the most active analyzed addresses, each appearing in ${formatCount(
                topDevices[0].packets_observed,
                "packet"
            )}.`
        );
    }

    if (largestConversation) {
        paragraphs.push(
            `${
                conversations.length === 1
                    ? "The only observed flow was"
                    : "The largest analyzed flow was"
            } ${formatConversationPair(
                largestConversation
            )}, totaling ${formatBytes(
                largestConversation.total_bytes
            )} of ${protocolPhrase(largestConversation.protocol)}.`
        );
    }

    if (firstEvent) {
        paragraphs.push(
            `The timeline begins with ${getTimelineEventTitle(
                firstEvent
            )}: ${getTimelineEventDescription(
                firstEvent
            )}. Timeline entries cover analyzed frames only.`
        );
    }

    paragraphs.push(
        notableProtocols.length > 0
            ? `Configured review labels were observed: ${notableProtocols.join(
                  ", "
              )}. A review label is not proof of the named application protocol or malicious activity.`
            : "No configured security-pattern rule triggered in the analyzed frames. Informational observations such as partial coverage or high packet counts are reported separately."
    );

    return paragraphs;
}
