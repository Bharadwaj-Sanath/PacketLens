import {
    useRef,
    useState,
    type ComponentType,
    type ReactNode,
} from "react";
import {
    ArrowUp,
    Clock3,
    Link2,
    Monitor,
    ShieldAlert,
} from "lucide-react";
import { Link } from "react-router-dom";

import PageState from "../components/common/PageState";
import EventEvidencePanel from "../components/reconstruction/EventEvidencePanel";
import ReconstructedEventCard from "../components/reconstruction/ReconstructedEventCard";
import { useCaptureData } from "../hooks/useCaptureData";
import type {
    Conversation,
    ReconstructedEvent,
} from "../types/analysis";
import {
    formatConversationPair,
    getConversationStatus,
    getMostActiveDevices,
    groupTimelineEvents,
} from "../utils/captureInsights";
import {
    formatBytes,
    formatCount,
    formatDuration,
    formatNumber,
    formatPercentage,
} from "../utils/format";
import {
    isMeaningfulReconstructedEvent,
    selectHighlightedEvents,
} from "../utils/reconstructionPresentation";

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
        reconstruction,
        reconstructedEvents,
        timeline,
    } = useCaptureData();

    const [selectedEvent, setSelectedEvent] =
        useState<ReconstructedEvent | null>(null);

    const topRef = useRef<HTMLDivElement | null>(null);
    const activityRef = useRef<HTMLDivElement | null>(null);
    const evidenceRef = useRef<HTMLDivElement | null>(null);

    const selectStoryEvent = (event: ReconstructedEvent) => {
        setSelectedEvent(event);
        window.setTimeout(() => {
            evidenceRef.current?.scrollIntoView({
                behavior: "smooth",
                block: "start",
            });
        }, 0);
    };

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

    const reconstructionSummary =
        reconstruction.data ?? analysis.reconstruction;

    const allReconstructedEvents =
        reconstructedEvents.data ?? analysis.events;

    const meaningfulEvents = allReconstructedEvents.filter(
        isMeaningfulReconstructedEvent
    );

    const highlightedEvents = selectHighlightedEvents(
        meaningfulEvents,
        6
    );

    const protocols = Object.entries(
        analysis.analysis.protocol_distribution
    ).sort((a, b) => b[1] - a[1]);

    const topProtocol = protocols[0];

    const topDevices = getMostActiveDevices(deviceList);
    const topDevice = topDevices[0];

    const largestConversation =
        findLargestConversation(
            conversationList
        );

    const highPacketCountConversations =
        conversationList.filter(
            (conversation) =>
                getConversationStatus(
                    conversation
                ) === "High packet count"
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
        topDevice?.packets_observed ?? 0;

    const attentionText =
        buildAttentionText(
            highPacketCountConversations.length,
            reviewConversations.length
        );

    return (
        <div ref={topRef} className="story-page">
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
                    address entities, flows, reconstructed
                    protocol events, and packet evidence.
                </p>
            </header>

            <div className="story-page__layout">
                <article className="story-article">
                    <StorySection title="Executive summary">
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
                                analysis.capture_summary.unique_endpoints,
                                "address entity",
                                "address entities"
                            )}{" "}
                            over{" "}
                            {formatDuration(
                                analysis.capture_summary.capture_duration
                            )}. It reconstructed{" "}
                            {formatCount(
                                conversationList.length,
                                "flow"
                            )}{" "}
                            across{" "}
                            {formatCount(
                                protocols.length,
                                "primary traffic classification"
                            )}.
                        </p>

                        {topProtocol && (
                            <p>
                                {topProtocol[0] === "CMP over HTTP"
                                    ? "CMP over HTTP was the primary flow classification among analyzed packets."
                                    : `${topProtocol[0]} was the primary classification among analyzed packets.`}{" "}
                                Labels ending in “-associated” are
                                based on port evidence unless payload
                                confirmation is available.
                            </p>
                        )}
                    </StorySection>

                    <div ref={activityRef} className="story-reconstruction-anchor">
                    <StorySection title="Reconstructed activity">
                        <p>
                            The reconstruction engine produced{" "}
                            {formatCount(
                                reconstructionSummary.event_count,
                                "evidence-backed event"
                            )}, including{" "}
                            {formatCount(
                                reconstructionSummary.higher_level_event_count,
                                "higher-level event"
                            )}. Higher-level sessions, transactions, and protocol
                            events linked{" "}
                            {formatCount(
                                reconstructionSummary.higher_level_linked_packets,
                                "analyzed packet"
                            )}, covering{" "}
                            {formatPercentage(
                                reconstructionSummary.higher_level_evidence_coverage_percent
                            )}{" "}
                            of analyzed packet records. Separate flow-observation
                            events keep every analyzed packet traceable even when
                            no higher-level transaction can be reconstructed.
                        </p>

                        {highlightedEvents.length > 0 ? (
                            <>
                                <div className="story-reconstruction-list">
                                    {highlightedEvents.map((event) => (
                                        <ReconstructedEventCard
                                            key={event.event_id}
                                            event={event}
                                            selected={
                                                selectedEvent?.event_id ===
                                                event.event_id
                                            }
                                            onSelect={selectStoryEvent}
                                            compact
                                        />
                                    ))}
                                </div>

                                {meaningfulEvents.length >
                                    highlightedEvents.length && (
                                    <Link
                                        to="/timeline?mode=reconstructed"
                                        className="story-reconstruction-more"
                                    >
                                        Open all{" "}
                                        {formatCount(
                                            meaningfulEvents.length,
                                            "reconstructed event"
                                        )}{" "}
                                        in Timeline →
                                    </Link>
                                )}

                                {selectedEvent && (
                                    <div
                                        ref={evidenceRef}
                                        className="story-reconstruction-evidence"
                                    >
                                        <EventEvidencePanel
                                            key={selectedEvent.event_id}
                                            captureId={analysis.capture_id}
                                            event={selectedEvent}
                                            onClose={() =>
                                                setSelectedEvent(null)
                                            }
                                        />
                                        <div className="story-reconstruction-navigation">
                                            <button
                                                type="button"
                                                onClick={() =>
                                                    activityRef.current?.scrollIntoView({
                                                        behavior: "smooth",
                                                        block: "start",
                                                    })
                                                }
                                            >
                                                Back to reconstructed activity
                                            </button>
                                            <button
                                                type="button"
                                                onClick={() =>
                                                    topRef.current?.scrollIntoView({
                                                        behavior: "smooth",
                                                        block: "start",
                                                    })
                                                }
                                            >
                                                <ArrowUp size={15} />
                                                Back to top
                                            </button>
                                        </div>
                                    </div>
                                )}
                            </>
                        ) : (
                            <p className="story-reconstruction-empty">
                                No higher-level protocol transaction was
                                reconstructed for this capture. Flow evidence
                                remains available in the Flows and Timeline
                                views.
                            </p>
                        )}
                    </StorySection>
                    </div>

                    <StorySection title="Key observations">
                        <ul className="story-observations">
                            {topDevice && (
                                <Observation tone="cyan">
                                    {topDevices.length > 1
                                        ? `${topDevices
                                              .slice(0, 3)
                                              .map((device) => device.ip_address)
                                              .join(", ")} were tied as the most active analyzed addresses, each appearing in ${formatNumber(
                                              topDevicePackets
                                          )} packets.`
                                        : `${topDevice.ip_address} was the most active analyzed address, appearing in ${formatNumber(
                                              topDevicePackets
                                          )} packets.`}{" "}
                                    Endpoint-associated byte totals overlap and
                                    should not be summed.
                                </Observation>
                            )}

                            {largestConversation && (
                                <Observation tone="purple">
                                    {conversationList.length === 1
                                        ? "The only observed flow was "
                                        : "The largest analyzed flow was "}
                                    {formatConversationPair(
                                        largestConversation
                                    )}, with{" "}
                                    {formatBytes(
                                        largestConversation.total_bytes
                                    )}{" "}
                                    classified as{" "}
                                    {largestConversation.protocol || "unknown"}.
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
                            {topProtocol?.[0] ?? "primary"}{" "}
                            classification. Port-associated labels identify
                            likely services but do not prove payload contents,
                            encryption, or intent. Header-decoded protocols such
                            as ARP and ICMP are not port-inferred.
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
                            Start with the most active analyzed address,
                            the largest flow, incomplete coverage, and
                            any unknown traffic. Use
                            Endpoints, Flows, and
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
                            label={topDevices.length > 1 ? "Top addresses" : "Top address"}
                            value={
                                topDevice?.ip_address ??
                                "Unknown"
                            }
                            actionLabel="Open Endpoints"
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
                            actionLabel="Open Flow"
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


                        {meaningfulEvents.length > 0 && (
                            <EvidenceShortcut
                                icon={Clock3}
                                tone="purple"
                                label="Reconstructed events"
                                value={formatNumber(meaningfulEvents.length)}
                                actionLabel="Open reconstructed timeline"
                                to="/timeline?mode=reconstructed"
                            />
                        )}

                        <EvidenceShortcut
                            icon={ShieldAlert}
                            tone="danger"
                            label="Unknown traffic"
                            value={formatCount(
                                unknownPackets,
                                "packet"
                            )}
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
                    {formatCount(count, "packet")}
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
    highPacketCount: number,
    reviewCount: number
) {
    if (
        highPacketCount === 0 &&
        reviewCount === 0
    ) {
        return "No flow-level review label or high packet-count threshold was triggered by the current transparent rules.";
    }

    const parts: string[] = [];

    if (highPacketCount > 0) {
        parts.push(
            `${formatCount(
                highPacketCount,
                "flow"
            )} met the 1,000-packet informational threshold`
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
    )}. Packet-count thresholds and review labels are observations, not security verdicts.`;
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
