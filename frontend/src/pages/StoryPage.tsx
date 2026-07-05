import type {
    ComponentType,
    ReactNode,
} from "react";
import {
    Clock3,
    Link2,
    Monitor,
    ShieldAlert,
} from "lucide-react";
import { Link } from "react-router-dom";

import PageState from "../components/common/PageState";
import { useCaptureData } from "../hooks/useCaptureData";
import type {
    Conversation,
    Device,
} from "../types/analysis";
import {
    getConversationStatus,
    groupTimelineEvents,
} from "../utils/captureInsights";
import {
    formatBytes,
    formatDuration,
    formatNumber,
} from "../utils/format";

import "./StoryPage.css";

type ObservationTone =
    | "cyan"
    | "purple"
    | "amber";

type ProtocolTone =
    | "purple"
    | "cyan"
    | "pink"
    | "green"
    | "orange"
    | "slate";

export default function StoryPage() {
    const {
        analysis,
        devices,
        conversations,
        timeline,
    } = useCaptureData();

    if (!analysis) {
        return (
            <PageState title="Upload a capture first">
                PacketLens builds the network story from the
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

    const protocols = Object.entries(
        analysis.analysis.protocol_distribution
    ).sort((a, b) => b[1] - a[1]);

    const topProtocol = protocols[0];

    const topDevice = findTopDevice(
        deviceList
    );

    const largestConversation =
        findLargestConversation(
            conversationList
        );

    const highVolumeConversations =
        conversationList.filter(
            (conversation) =>
                getConversationStatus(
                    conversation
                ) === "High volume"
        );

    const reviewConversations =
        conversationList.filter(
            (conversation) =>
                getConversationStatus(
                    conversation
                ) === "Review"
        );

    const unknownPackets =
        findProtocolCount(
            protocols,
            "Unknown"
        );

    const groups =
        groupTimelineEvents(
            timelineEvents,
            30
        );

    const peakGroup =
        groups.length > 0
            ? groups.reduce(
                  (largest, group) =>
                      group.events.length >
                      largest.events.length
                          ? group
                          : largest,
                  groups[0]
              )
            : null;

    const firstTimestamp =
        timelineEvents.length > 0
            ? Math.min(
                  ...timelineEvents.map(
                      (event) =>
                          event.timestamp
                  )
              )
            : 0;
              
    const peakWindowLabel =
        peakGroup
            ? formatWindowLabel(
                  peakGroup.start,
                  peakGroup.end,
                  firstTimestamp
              )
            : "Unknown";

    const peakWindowStart =
        peakGroup
            ? Math.max(
                  0,
                  Math.round(
                      peakGroup.start -
                          firstTimestamp
                  )
              )
            : null;

    const topDevicePackets =
        topDevice
            ? topDevice.packets_sent +
              topDevice.packets_received
            : 0;

    const topDeviceBytes =
        topDevice
            ? topDevice.bytes_sent +
              topDevice.bytes_received
            : 0;

    const attentionText =
        buildAttentionText(
            highVolumeConversations.length,
            reviewConversations.length
        );

    return (
        <div className="story-page">
            <header className="story-page__header">
                <p className="story-page__kicker">
                    ANALYST NARRATIVE
                </p>

                <h1 className="story-page__title">
                    Network Story
                </h1>

                <p className="story-page__description">
                    A plain-English interpretation
                    generated from capture statistics,
                    devices, connections, and timeline
                    evidence.
                </p>
            </header>

            <div className="story-page__layout">
                <article className="story-article">
                    <StorySection title="Executive summary">
                        <p>
                            PacketLens reviewed{" "}
                            {formatNumber(
                                analysis
                                    .capture_summary
                                    .total_packets
                            )}{" "}
                            packets from{" "}
                            {formatNumber(
                                analysis
                                    .capture_summary
                                    .unique_devices
                            )}{" "}
                            devices over{" "}
                            {formatDuration(
                                analysis
                                    .capture_summary
                                    .capture_duration
                            )}
                            . The capture contains{" "}
                            {formatNumber(
                                conversationList
                                    .length
                            )}{" "}
                            reconstructed conversations
                            across{" "}
                            {formatNumber(
                                protocols.length
                            )}{" "}
                            port-associated or transport labels.
                        </p>

                        {topProtocol && (
                            <p>
                                {topProtocol[0]} was the dominant
                                label, which describes the
                                traffic shape—not intent or
                                compromise.
                            </p>
                        )}
                    </StorySection>

                    <StorySection title="Key observations">
                        <ul className="story-observations">
                            {topDevice && (
                                <Observation tone="cyan">
                                    {topDevice.ip_address} was
                                    the most active observed endpoint
                                    with{" "}
                                    {formatNumber(
                                        topDevicePackets
                                    )}{" "}
                                    packets and{" "}
                                    {formatBytes(
                                        topDeviceBytes
                                    )}{" "}
                                    of endpoint activity.
                                </Observation>
                            )}

                            {largestConversation && (
                                <Observation tone="purple">
                                    The largest observed conversation
                                    accounted for{" "}
                                    {formatBytes(
                                        largestConversation
                                            .total_bytes
                                    )}{" "}
                                    of{" "}
                                    {largestConversation.protocol ||
                                        "unknown"}
                                    -associated traffic between{" "}
                                    {
                                        largestConversation.source_ip
                                    }{" "}
                                    and{" "}
                                    {
                                        largestConversation.destination_ip
                                    }
                                    .
                                </Observation>
                            )}

                            <Observation tone="amber">
                                {attentionText}
                            </Observation>
                        </ul>
                    </StorySection>

                    <StorySection title="Traffic pattern">
                        <p>
                            Traffic was concentrated around the{" "}
                            {topProtocol?.[0] ??
                                "dominant"}{" "}
                            label. Application labels are inferred
                            from common ports, so they describe
                            association rather than proving payload
                            contents, encryption, or intent.
                        </p>

                        <div className="story-protocols">
                            {protocols
                                .slice(0, 5)
                                .map(
                                    ([
                                        protocol,
                                        count,
                                    ]) => (
                                        <ProtocolBar
                                            key={
                                                protocol
                                            }
                                            protocol={
                                                protocol
                                            }
                                            count={
                                                count
                                            }
                                            totalPackets={
                                                analysis
                                                    .capture_summary
                                                    .total_packets
                                            }
                                        />
                                    )
                                )}
                        </div>
                    </StorySection>

                    <StorySection title="Conclusion">
                        <p>
                            Start with the most active endpoint,
                            the largest conversation, and
                            any unknown traffic. Use
                            Devices, Connections, and
                            Timeline to move from this
                            summary to supporting evidence.
                        </p>
                    </StorySection>
                </article>

                <aside className="story-evidence">
                    <p className="story-evidence__kicker">
                        EVIDENCE SHORTCUTS
                    </p>

                    <div className="story-evidence__list">
                        <EvidenceShortcut
                            icon={Monitor}
                            tone="cyan"
                            label="Top endpoint"
                            value={
                                topDevice?.ip_address ??
                                "Unknown"
                            }
                            actionLabel="Open Devices"
                            to={
                                topDevice
                                    ? `/devices?device=${encodeURIComponent(
                                          topDevice.ip_address
                                      )}`
                                    : "/devices"
                            }
                        />

                        <EvidenceShortcut
                            icon={Link2}
                            tone="purple"
                            label="Largest flow"
                            value={
                                largestConversation
                                    ? `${formatBytes(
                                          largestConversation.total_bytes
                                      )} ${
                                          largestConversation.protocol ||
                                          "Unknown"
                                      }`
                                    : "None"
                            }
                            actionLabel="Open Connection"
                            to={
                                largestConversation
                                    ? `/connections?device=${encodeURIComponent(
                                          largestConversation.source_ip
                                      )}`
                                    : "/connections"
                            }
                        />

                        <EvidenceShortcut
                            icon={Clock3}
                            tone="cyan"
                            label="Peak activity"
                            value={peakWindowLabel}
                            actionLabel="Open Timeline"
                            to={
                                peakWindowStart !== null
                                    ? `/timeline?windowStart=${peakWindowStart}`
                                    : "/timeline"
                            }
                        />

                        <EvidenceShortcut
                            icon={ShieldAlert}
                            tone="danger"
                            label="Unknown traffic"
                            value={`${formatNumber(
                                unknownPackets
                            )} packets`}
                            actionLabel="Review evidence"
                            to={
                                unknownPackets > 0
                                    ? "/timeline?protocol=Unknown&mode=raw"
                                    : "/report"
                            }
                        />
                    </div>
                </aside>
            </div>
        </div>
    );
}

function StorySection({
    title,
    children,
}: {
    title: string;
    children: ReactNode;
}) {
    return (
        <section className="story-section">
            <h2>{title}</h2>

            <div className="story-section__content">
                {children}
            </div>
        </section>
    );
}

function Observation({
    children,
    tone,
}: {
    children: ReactNode;
    tone: ObservationTone;
}) {
    return (
        <li className="story-observation">
            <span
                className={`story-observation__dot story-observation__dot--${tone}`}
            />

            <span>{children}</span>
        </li>
    );
}

function ProtocolBar({
    protocol,
    count,
    totalPackets,
}: {
    protocol: string;
    count: number;
    totalPackets: number;
}) {
    const percentage =
        (count /
            Math.max(
                totalPackets,
                1
            )) *
        100;

    const tone =
        getProtocolTone(protocol);

    return (
        <div className="story-protocol">
            <div className="story-protocol__labels">
                <span>{protocol}</span>

                <span>
                    {formatNumber(count)} packets
                </span>
            </div>

            <div className="story-protocol__track">
                <span
                    className={`story-protocol__fill story-protocol__fill--${tone}`}
                    style={{
                        width: `${Math.min(
                            100,
                            Math.max(
                                percentage,
                                2
                            )
                        )}%`,
                    }}
                />
            </div>
        </div>
    );
}

function EvidenceShortcut({
    icon: Icon,
    tone,
    label,
    value,
    actionLabel,
    to,
}: {
    icon: ComponentType<{
        size?: number;
        strokeWidth?: number;
    }>;
    tone:
        | "cyan"
        | "purple"
        | "danger";
    label: string;
    value: string;
    actionLabel: string;
    to: string;
}) {
    return (
        <section className="story-shortcut">
            <p className="story-shortcut__label">
                {label}
            </p>

            <p className="story-shortcut__value">
                {value}
            </p>

            <Link
                to={to}
                className={`story-shortcut__button story-shortcut__button--${tone}`}
            >
                <Icon
                    size={16}
                    strokeWidth={1.8}
                />

                <span>{actionLabel}</span>
            </Link>
        </section>
    );
}

function findTopDevice(
    devices: Device[]
) {
    return [...devices].sort(
        (a, b) =>
            b.packets_sent +
            b.packets_received -
            (a.packets_sent +
                a.packets_received)
    )[0];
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

function buildAttentionText(
    highVolumeCount: number,
    reviewCount: number
) {
    if (
        highVolumeCount === 0 &&
        reviewCount === 0
    ) {
        return "No high-attention conversations were flagged by the current transparent heuristics.";
    }

    const parts: string[] = [];

    if (highVolumeCount > 0) {
        parts.push(
            `${formatNumber(
                highVolumeCount
            )} ${
                highVolumeCount === 1
                    ? "conversation is"
                    : "conversations are"
            } marked high volume`
        );
    }

    if (reviewCount > 0) {
        parts.push(
            `${formatNumber(
                reviewCount
            )} ${
                reviewCount === 1
                    ? "is"
                    : "are"
            } marked for review`
        );
    }

    return `${parts.join(
        " and "
    )} by transparent heuristics.`;
}

function formatWindowLabel(
    start: number,
    end: number,
    firstTimestamp: number
) {
    const from = Math.max(
        0,
        Math.round(
            start - firstTimestamp
        )
    );

    const to = Math.max(
        from,
        Math.round(
            end - firstTimestamp
        )
    );

    return `${formatClock(
        from
    )}–${formatClock(to)}`;
}

function formatClock(seconds: number) {
    const hours = Math.floor(
        seconds / 3600
    )
        .toString()
        .padStart(2, "0");

    const minutes = Math.floor(
        (seconds % 3600) / 60
    )
        .toString()
        .padStart(2, "0");

    const secs = Math.floor(
        seconds % 60
    )
        .toString()
        .padStart(2, "0");

    return hours !== "00"
        ? `${hours}:${minutes}:${secs}`
        : `${minutes}:${secs}`;
}

function getProtocolTone(
    protocol: string
): ProtocolTone {
    const normalized =
        protocol.toUpperCase();

    if (
        normalized === "HTTPS" ||
        normalized === "TLS"
    ) {
        return "purple";
    }

    if (normalized === "DNS") {
        return "cyan";
    }

    if (
        normalized === "UDP" ||
        normalized === "TCP"
    ) {
        return "pink";
    }

    if (normalized === "ICMP") {
        return "green";
    }

    if (
        normalized === "UNKNOWN"
    ) {
        return "orange";
    }

    return "slate";
}
