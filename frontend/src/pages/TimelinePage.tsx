import {
    useEffect,
    useMemo,
    useRef,
    useState,
    type ReactNode,
} from "react";
import { ChevronDown, RadioTower, Search } from "lucide-react";
import {
    Link,
    useLocation,
    useSearchParams,
} from "react-router-dom";

import "./TimelinePage.css";

import PageState from "../components/common/PageState";
import EventEvidencePanel from "../components/reconstruction/EventEvidencePanel";
import ReconstructedEventCard from "../components/reconstruction/ReconstructedEventCard";
import { useCaptureData } from "../hooks/useCaptureData";
import type {
    ReconstructedEvent,
    TimelineEvent,
} from "../types/analysis";
import {
    formatCount,
    formatNumber,
    formatPercentage,
    formatTimestamp,
} from "../utils/format";
import {
    getTimelineEventDescription,
    getTimelineEventTitle,
} from "../utils/timelinePresentation";
import {
    isMeaningfulReconstructedEvent,
} from "../utils/reconstructionPresentation";

type TimelineMode = "reconstructed" | "summary" | "raw";

type TimelineWindow = {
    key: string;
    startOffset: number;
    endOffset: number;
    events: TimelineEvent[];
};

const WINDOW_SECONDS = 30;
const RAW_PAGE_SIZE = 120;
const RECONSTRUCTED_PAGE_SIZE = 80;

function getRequestedWindowKey(
    requestedWindowStart: number | null
): string | null {
    if (
        requestedWindowStart === null ||
        !Number.isFinite(
            requestedWindowStart
        ) ||
        requestedWindowStart < 0 ||
        requestedWindowStart %
            WINDOW_SECONDS !==
            0
    ) {
        return null;
    }

    const bucket = Math.floor(
        requestedWindowStart /
            WINDOW_SECONDS
    );

    return `${bucket}-${requestedWindowStart}-${
        requestedWindowStart +
        WINDOW_SECONDS
    }`;
}

export default function TimelinePage() {
    const location = useLocation();

    return (
        <TimelinePageContent
            key={location.search}
        />
    );
}

function TimelinePageContent() {
    const {
        analysis,
        reconstruction,
        reconstructedEvents,
        timeline,
    } = useCaptureData();

    const [searchParams] = useSearchParams();

    const requestedSource =
        searchParams.get("source") ?? "";

    const requestedDestination =
        searchParams.get("destination") ?? "";

    const requestedWindowStartValue =
        searchParams.get("windowStart");

    const requestedEventId =
        searchParams.get("eventId");

    const requestedWindowStart =
        requestedWindowStartValue === null
            ? null
            : Number(
                  requestedWindowStartValue
              );

    const [query, setQuery] = useState(
        searchParams.get("device") ??
            requestedSource
    );

    const [protocol, setProtocol] = useState(
        searchParams.get("protocol") ??
            "all"
    );

    const [mode, setMode] =
        useState<TimelineMode>(() => {
            if (
                requestedWindowStart !== null &&
                Number.isFinite(requestedWindowStart)
            ) {
                return "summary";
            }

            if (requestedEventId) {
                return "reconstructed";
            }

            const requestedMode = searchParams.get("mode");
            if (
                requestedMode === "raw" ||
                requestedMode === "summary" ||
                requestedMode === "reconstructed"
            ) {
                return requestedMode;
            }

            return analysis?.events.some(
                isMeaningfulReconstructedEvent
            )
                ? "reconstructed"
                : "summary";
        });

    const [expandedGroup, setExpandedGroup] =
        useState<string | null>(() =>
            getRequestedWindowKey(
                requestedWindowStart
            )
        );

    const [
        visibleRawEvents,
        setVisibleRawEvents,
    ] = useState(RAW_PAGE_SIZE);

    const [
        visibleReconstructedEvents,
        setVisibleReconstructedEvents,
    ] = useState(RECONSTRUCTED_PAGE_SIZE);

    const [
        selectedReconstructedEvent,
        setSelectedReconstructedEvent,
    ] = useState<ReconstructedEvent | null>(null);

    const [
        selectedRawWindow,
        setSelectedRawWindow,
    ] = useState<TimelineWindow | null>(
        null
    );

    const events = useMemo(
        () => timeline.data ?? [],
        [timeline.data]
    );

    const reconstructionSummary =
        reconstruction.data ?? analysis?.reconstruction;

    const allReconstructedEvents = useMemo(
        () => reconstructedEvents.data ?? [],
        [reconstructedEvents.data]
    );

    const meaningfulReconstructedEvents = useMemo(
        () =>
            allReconstructedEvents.filter(
                isMeaningfulReconstructedEvent
            ),
        [allReconstructedEvents]
    );

    const protocols = useMemo(
        () =>
            [
                ...new Set([
                    ...events.map((event) => event.protocol),
                    ...meaningfulReconstructedEvents.map(
                        (event) => event.protocol
                    ),
                ]),
            ]
                .filter(Boolean)
                .sort(),
        [events, meaningfulReconstructedEvents]
    );

    const firstTimestamp = useMemo(
        () =>
            [...events].sort(
                (a, b) =>
                    a.timestamp -
                    b.timestamp
            )[0]?.timestamp ?? 0,
        [events]
    );

    const filteredEvents = useMemo(() => {
        const normalizedQuery = query
            .trim()
            .toLowerCase();

        return events.filter((event) => {
            const searchable = `
                ${getTimelineEventTitle(event)}
                ${getTimelineEventDescription(event)}
                ${event.source_ip}
                ${event.destination_ip}
                ${event.protocol}
            `.toLowerCase();

            const matchesQuery =
                searchable.includes(
                    normalizedQuery
                );

            const matchesProtocol =
                protocol === "all" ||
                event.protocol ===
                    protocol;

            /*
             * Flows may be bidirectional, unidirectional, multicast, or broadcast.
             * Include events flowing in either direction.
             */
            const matchesEndpoints =
                !requestedSource ||
                !requestedDestination ||
                (event.source_ip ===
                    requestedSource &&
                    event.destination_ip ===
                        requestedDestination) ||
                (event.source_ip ===
                    requestedDestination &&
                    event.destination_ip ===
                        requestedSource);

            return (
                matchesQuery &&
                matchesProtocol &&
                matchesEndpoints
            );
        });
    }, [
        events,
        protocol,
        query,
        requestedDestination,
        requestedSource,
    ]);

    const filteredReconstructedEvents = useMemo(() => {
        const normalizedQuery = query.trim().toLowerCase();

        return meaningfulReconstructedEvents.filter((event) => {
            const searchable = `
                ${event.title}
                ${event.summary}
                ${event.source_ip}
                ${event.destination_ip}
                ${event.protocol}
                ${event.category}
                ${event.event_type}
            `.toLowerCase();

            const matchesQuery = searchable.includes(normalizedQuery);
            const matchesProtocol =
                protocol === "all" || event.protocol === protocol;

            return matchesQuery && matchesProtocol;
        });
    }, [meaningfulReconstructedEvents, protocol, query]);

    const groups = useMemo(
        () =>
            buildTimelineWindows(
                filteredEvents,
                firstTimestamp,
                WINDOW_SECONDS
            ),
        [filteredEvents, firstTimestamp]
    );

    useEffect(() => {
        const requestedKey =
            getRequestedWindowKey(
                requestedWindowStart
            );

        if (
            !requestedKey ||
            !groups.some(
                (group) =>
                    group.key === requestedKey
            )
        ) {
            return;
        }

        const frame =
            window.requestAnimationFrame(
                () => {
                    document
                        .querySelector<HTMLElement>(
                            `[data-timeline-window="${requestedKey}"]`
                        )
                        ?.scrollIntoView({
                            behavior: "smooth",
                            block: "center",
                        });
                }
            );

        return () =>
            window.cancelAnimationFrame(
                frame
            );
    }, [
        groups,
        requestedWindowStart,
    ]);

    const requestedReconstructedEvent = useMemo(
        () =>
            requestedEventId
                ? meaningfulReconstructedEvents.find(
                      (event) => event.event_id === requestedEventId
                  ) ?? null
                : null,
        [meaningfulReconstructedEvents, requestedEventId]
    );

    const activeReconstructedEvent =
        selectedReconstructedEvent ?? requestedReconstructedEvent;

    const maxGroupEvents = useMemo(
        () =>
            Math.max(
                ...groups.map(
                    (group) =>
                        group.events.length
                ),
                1
            ),
        [groups]
    );

    if (!analysis) {
        return (
            <PageState title="Upload a capture first">
                Timeline events are
                reconstructed from packet
                timestamps.
            </PageState>
        );
    }

    function changeMode(
        nextMode: TimelineMode
    ) {
        setMode(nextMode);
        setExpandedGroup(null);
        setSelectedRawWindow(null);
        setVisibleRawEvents(
            RAW_PAGE_SIZE
        );
        setVisibleReconstructedEvents(
            RECONSTRUCTED_PAGE_SIZE
        );
        setSelectedReconstructedEvent(null);
    }

    function openRawWindow(
        group: TimelineWindow
    ) {
        setSelectedRawWindow(group);
        setMode("raw");
        setExpandedGroup(null);
        setVisibleRawEvents(
            RAW_PAGE_SIZE
        );

        document
            .querySelector<HTMLElement>(
                ".app-main"
            )
            ?.scrollTo({
                top: 0,
                behavior: "smooth",
            });
    }

    return (
        <div className="timeline-page">
            <header className="timeline-page__header">
                <p className="timeline-page__kicker">
                    ACTIVITY SEQUENCE
                </p>

                <h1 className="timeline-page__title">
                    Timeline
                </h1>

                <p className="timeline-page__description">
                    {formatCount(events.length, "packet event")} and{" "}
                    {formatCount(
                        meaningfulReconstructedEvents.length,
                        "higher-level reconstructed event"
                    )}. Use reconstructed mode for sessions and transactions,
                    summary mode for activity density, or raw mode for individual
                    parsed packet records.
                </p>
            </header>

            <section className="timeline-toolbar">
                <label className="timeline-toolbar__search">
                    <Search
                        size={17}
                        strokeWidth={1.8}
                    />

                    <input
                        value={query}
                        onChange={(event) => {
                            setQuery(
                                event.target
                                    .value
                            );

                            setExpandedGroup(
                                null
                            );

                            setSelectedRawWindow(
                                null
                            );

                            setVisibleRawEvents(
                                RAW_PAGE_SIZE
                            );
                            setVisibleReconstructedEvents(
                                RECONSTRUCTED_PAGE_SIZE
                            );
                            setSelectedReconstructedEvent(null);
                        }}
                        placeholder="Search event, IP, or description"
                        aria-label="Search timeline"
                    />
                </label>

                <select
                    value={protocol}
                    onChange={(event) => {
                        setProtocol(
                            event.target
                                .value
                        );

                        setExpandedGroup(
                            null
                        );

                        setSelectedRawWindow(
                            null
                        );

                        setVisibleRawEvents(
                            RAW_PAGE_SIZE
                        );
                        setVisibleReconstructedEvents(
                            RECONSTRUCTED_PAGE_SIZE
                        );
                        setSelectedReconstructedEvent(null);
                    }}
                    className="timeline-toolbar__protocol"
                    aria-label="Filter timeline by protocol"
                >
                    <option value="all">
                        All protocols
                    </option>

                    {protocols.map(
                        (item) => (
                            <option
                                key={item}
                                value={item}
                            >
                                {item}
                            </option>
                        )
                    )}
                </select>

                <div
                    className="timeline-toolbar__modes"
                    aria-label="Timeline display mode"
                >
                    <ModeButton
                        active={mode === "reconstructed"}
                        onClick={() => changeMode("reconstructed")}
                    >
                        Reconstructed
                    </ModeButton>

                    <ModeButton
                        active={
                            mode ===
                            "summary"
                        }
                        onClick={() =>
                            changeMode(
                                "summary"
                            )
                        }
                    >
                        Summary
                    </ModeButton>

                    <ModeButton
                        active={
                            mode === "raw"
                        }
                        onClick={() =>
                            changeMode(
                                "raw"
                            )
                        }
                    >
                        Raw events
                    </ModeButton>
                </div>
            </section>

            <section className="timeline-replay-cta">
                <div>
                    <p>VISUAL REPLAY</p>
                    <h2>Watch communication unfold on the network map</h2>
                    <span>
                        Replay uses this capture's timestamps and links every visual
                        moment back to Timeline evidence.
                    </span>
                </div>

                <Link to="/replay">
                    <RadioTower size={17} />
                    Open Network Replay
                </Link>
            </section>

            {mode === "reconstructed" ? (
                <ReconstructedTimeline
                    captureId={analysis.capture_id}
                    events={filteredReconstructedEvents}
                    higherLevelEventCount={
                        reconstructionSummary?.higher_level_event_count ?? 0
                    }
                    higherLevelLinkedPackets={
                        reconstructionSummary?.higher_level_linked_packets ?? 0
                    }
                    higherLevelCoveragePercent={
                        reconstructionSummary
                            ?.higher_level_evidence_coverage_percent ?? 0
                    }
                    visibleCount={visibleReconstructedEvents}
                    selectedEvent={activeReconstructedEvent}
                    onSelect={setSelectedReconstructedEvent}
                    onCloseEvidence={() =>
                        setSelectedReconstructedEvent(null)
                    }
                    onLoadMore={() =>
                        setVisibleReconstructedEvents(
                            (current) =>
                                current + RECONSTRUCTED_PAGE_SIZE
                        )
                    }
                />
            ) : mode === "summary" ? (
                <SummaryTimeline
                    groups={groups}
                    maxGroupEvents={
                        maxGroupEvents
                    }
                    expandedGroup={
                        expandedGroup
                    }
                    onToggle={(key) =>
                        setExpandedGroup(
                            (current) =>
                                current === key
                                    ? null
                                    : key
                        )
                    }
                    onOpenRaw={
                        openRawWindow
                    }
                />
            ) : (
                <RawTimeline
                    events={
                        selectedRawWindow
                            ?.events ??
                        filteredEvents
                    }
                    visibleCount={
                        visibleRawEvents
                    }
                    windowLabel={
                        selectedRawWindow
                            ? formatWindow(
                                  selectedRawWindow
                                      .startOffset,
                                  selectedRawWindow
                                      .endOffset
                              )
                            : null
                    }
                    onClearWindow={
                        selectedRawWindow
                            ? () => {
                                  setSelectedRawWindow(
                                      null
                                  );

                                  setVisibleRawEvents(
                                      RAW_PAGE_SIZE
                                  );
                              }
                            : undefined
                    }
                    onLoadMore={() =>
                        setVisibleRawEvents(
                            (current) =>
                                current +
                                RAW_PAGE_SIZE
                        )
                    }
                />
            )}

            {(timeline.isFetching || reconstructedEvents.isFetching) && (
                <p className="timeline-page__refreshing">
                    Refreshing full timeline and reconstructed evidence...
                </p>
            )}
        </div>
    );
}

function ReconstructedTimeline({
    captureId,
    events,
    higherLevelEventCount,
    higherLevelLinkedPackets,
    higherLevelCoveragePercent,
    visibleCount,
    selectedEvent,
    onSelect,
    onCloseEvidence,
    onLoadMore,
}: {
    captureId: string | null;
    events: ReconstructedEvent[];
    higherLevelEventCount: number;
    higherLevelLinkedPackets: number;
    higherLevelCoveragePercent: number;
    visibleCount: number;
    selectedEvent: ReconstructedEvent | null;
    onSelect(event: ReconstructedEvent): void;
    onCloseEvidence(): void;
    onLoadMore(): void;
}) {
    const visibleEvents = events.slice(0, visibleCount);
    const remainingEvents = Math.max(events.length - visibleEvents.length, 0);
    const nextEventCount = Math.min(
        RECONSTRUCTED_PAGE_SIZE,
        remainingEvents
    );
    const evidenceRef = useRef<HTMLDivElement | null>(null);

    useEffect(() => {
        if (!selectedEvent) {
            return;
        }

        evidenceRef.current?.scrollTo({
            top: 0,
            behavior: "smooth",
        });

        if (window.innerWidth <= 980) {
            evidenceRef.current?.scrollIntoView({
                behavior: "smooth",
                block: "start",
            });
        }
    }, [selectedEvent]);

    return (
        <section className="timeline-reconstruction">
            <div className="timeline-reconstruction__summary">
                <div>
                    <span>MATCHING HIGHER-LEVEL EVENTS</span>
                    <strong>{formatNumber(events.length)}</strong>
                </div>
                <div>
                    <span>TOTAL HIGHER-LEVEL EVENTS</span>
                    <strong>{formatNumber(higherLevelEventCount)}</strong>
                </div>
                <div>
                    <span>HIGHER-LEVEL LINKED PACKETS</span>
                    <strong>{formatNumber(higherLevelLinkedPackets)}</strong>
                </div>
                <div>
                    <span>HIGHER-LEVEL PACKET COVERAGE</span>
                    <strong>
                        {formatPercentage(higherLevelCoveragePercent)}
                    </strong>
                </div>
            </div>

            {events.length === 0 ? (
                <div className="timeline-empty-state timeline-reconstruction__empty">
                    No higher-level reconstructed events match the current
                    filters. Flow observations and individual packet records
                    remain available in Summary and Raw events modes.
                </div>
            ) : (
                <div className="timeline-reconstruction__layout">
                    <div className="timeline-reconstruction__list">
                        {visibleEvents.map((event) => (
                            <ReconstructedEventCard
                                key={event.event_id}
                                event={event}
                                selected={
                                    selectedEvent?.event_id === event.event_id
                                }
                                onSelect={onSelect}
                            />
                        ))}

                        {visibleEvents.length < events.length && (
                            <button
                                type="button"
                                onClick={onLoadMore}
                                className="timeline-reconstruction__load-more"
                            >
                                Load {formatNumber(nextEventCount)} more reconstructed events ·{" "}
                                {formatNumber(visibleEvents.length)} of{" "}
                                {formatNumber(events.length)} shown
                            </button>
                        )}
                    </div>

                    <div
                        ref={evidenceRef}
                        className="timeline-reconstruction__evidence"
                    >
                        {selectedEvent ? (
                            <EventEvidencePanel
                                key={selectedEvent.event_id}
                                captureId={captureId}
                                event={selectedEvent}
                                onClose={onCloseEvidence}
                            />
                        ) : (
                            <div className="timeline-reconstruction__placeholder">
                                <p>EVENT EVIDENCE</p>
                                <h3>Select a reconstructed event</h3>
                                <span>
                                    Inspect its summary, classification scope,
                                    reconstructed fields, supporting packet
                                    numbers, payload evidence, and parsed packet
                                    records.
                                </span>
                            </div>
                        )}
                    </div>
                </div>
            )}
        </section>
    );
}

function SummaryTimeline({
    groups,
    maxGroupEvents,
    expandedGroup,
    onToggle,
    onOpenRaw,
}: {
    groups: TimelineWindow[];
    maxGroupEvents: number;
    expandedGroup: string | null;
    onToggle(key: string): void;
    onOpenRaw(
        group: TimelineWindow
    ): void;
}) {
    return (
        <section className="timeline-summary-card">
            {groups.length === 0 ? (
                <div className="timeline-empty-state">
                    No timeline buckets match
                    the current filters.
                </div>
            ) : (
                groups.map((group) => {
                    const expanded =
                        expandedGroup ===
                        group.key;

                    const counts =
                        countProtocols(
                            group.events
                        );

                    const density =
                        (group.events
                            .length /
                            maxGroupEvents) *
                        100;

                    return (
                        <article
                            key={group.key}
                            data-timeline-window={
                                group.key
                            }
                            className={`timeline-window ${
                                expanded
                                    ? "timeline-window--expanded"
                                    : ""
                            }`}
                        >
                            <button
                                type="button"
                                onClick={() =>
                                    onToggle(
                                        group.key
                                    )
                                }
                                aria-expanded={
                                    expanded
                                }
                                className="timeline-window__summary"
                            >
                                <div className="timeline-window__time">
                                    <span className="timeline-window__dot" />

                                    <div>
                                        <p className="timeline-window__label">
                                            {formatWindow(
                                                group.startOffset,
                                                group.endOffset
                                            )}
                                        </p>

                                        <p className="timeline-window__origin">
                                            from capture
                                            start
                                        </p>
                                    </div>
                                </div>

                                <div className="timeline-window__count">
                                    <p>
                                        {formatCount(
                                            group.events.length,
                                            "event"
                                        )}
                                    </p>

                                    <span>
                                        {summarizeProtocols(
                                            counts
                                        )}
                                    </span>
                                </div>

                                <div className="timeline-window__density">
                                    <span className="timeline-window__track">
                                        <span
                                            className={`timeline-window__fill ${
                                                density >=
                                                70
                                                    ? "timeline-window__fill--peak"
                                                    : ""
                                            }`}
                                            style={{
                                                width: `${Math.min(
                                                    100,
                                                    Math.max(
                                                        density,
                                                        6
                                                    )
                                                )}%`,
                                            }}
                                        />
                                    </span>
                                </div>

                                <ChevronDown
                                    size={17}
                                    strokeWidth={
                                        1.8
                                    }
                                    className={`timeline-window__chevron ${
                                        expanded
                                            ? "timeline-window__chevron--expanded"
                                            : ""
                                    }`}
                                />
                            </button>

                            {expanded && (
                                <TimelineWindowInsights
                                    group={
                                        group
                                    }
                                    onOpenRaw={() =>
                                        onOpenRaw(
                                            group
                                        )
                                    }
                                />
                            )}
                        </article>
                    );
                })
            )}
        </section>
    );
}

function RawTimeline({
    events,
    visibleCount,
    windowLabel,
    onClearWindow,
    onLoadMore,
}: {
    events: TimelineEvent[];
    visibleCount: number;
    windowLabel: string | null;
    onClearWindow?: () => void;
    onLoadMore(): void;
}) {
    const visibleEvents =
        events.slice(0, visibleCount);
    const remainingEvents = Math.max(events.length - visibleEvents.length, 0);
    const nextEventCount = Math.min(RAW_PAGE_SIZE, remainingEvents);

    return (
        <>
            {windowLabel && (
                <div className="timeline-raw-filter">
                    <div>
                        <span>
                            SELECTED WINDOW
                        </span>

                        <strong>
                            {windowLabel}
                        </strong>

                        <p>
                            Showing raw events
                            from this 30-second
                            bucket only.
                        </p>
                    </div>

                    <button
                        type="button"
                        onClick={
                            onClearWindow
                        }
                    >
                        Show all raw events
                    </button>
                </div>
            )}

            <section className="timeline-raw-card">
                <div className="timeline-raw__header">
                    <span>TIME</span>
                    <span>EVENT</span>
                    <span>
                        PROTOCOL
                    </span>
                </div>

                {visibleEvents.length ===
                0 ? (
                    <div className="timeline-empty-state">
                        No raw events match
                        the current filters.
                    </div>
                ) : (
                    visibleEvents.map(
                        (
                            event,
                            index
                        ) => (
                            <TimelineEventRow
                                key={`${event.timestamp}-${index}`}
                                event={event}
                                raw
                            />
                        )
                    )
                )}
            </section>

            <footer className="timeline-raw__footer">
                <p>
                    Showing{" "}
                    {formatNumber(
                        visibleEvents.length
                    )}{" "}
                    of{" "}
                    {formatCount(
                        events.length,
                        "raw event"
                    )}
                </p>

                {events.length >
                    visibleCount && (
                    <button
                        type="button"
                        onClick={
                            onLoadMore
                        }
                        className="timeline-raw__load-button"
                    >
                        Load {formatNumber(nextEventCount)} more raw events ·{" "}
                        {formatNumber(visibleEvents.length)} of{" "}
                        {formatNumber(events.length)} shown
                    </button>
                )}
            </footer>
        </>
    );
}

function TimelineWindowInsights({
    group,
    onOpenRaw,
}: {
    group: TimelineWindow;
    onOpenRaw(): void;
}) {
    const insights =
        buildWindowInsights(
            group.events
        );

    return (
        <div className="timeline-insights">
            <div className="timeline-insights__top">
                <div className="timeline-insights__summary">
                    <p className="timeline-insights__kicker">
                        BUCKET SUMMARY
                    </p>

                    <h3>
                        {
                            insights
                                .headline
                        }
                    </h3>

                    <p>
                        {
                            insights
                                .description
                        }
                    </p>
                </div>

                <button
                    type="button"
                    onClick={
                        onOpenRaw
                    }
                    className="timeline-insights__raw-button"
                >
                    Open raw events →
                </button>
            </div>

            <div className="timeline-insights__metrics">
                <InsightMetric
                    label="PROTOCOLS"
                    value={formatNumber(
                        insights
                            .protocols
                            .length
                    )}
                />

                <InsightMetric
                    label="ADDRESSES"
                    value={formatNumber(
                        insights.endpointCount
                    )}
                />

                <InsightMetric
                    label="IP PAIRS"
                    value={formatNumber(
                        insights
                            .pairs
                            .length
                    )}
                />

                <InsightMetric
                    label="OBSERVED SPAN"
                    value={formatEventSpan(
                        insights.span
                    )}
                />
            </div>

            <div className="timeline-insights__columns">
                <section className="timeline-insights__section">
                    <h4>
                        Protocol composition
                    </h4>

                    <div className="timeline-insights__protocols">
                        {insights.protocols.map(
                            (
                                protocol
                            ) => (
                                <div
                                    key={
                                        protocol.name
                                    }
                                    className="timeline-insight-protocol"
                                >
                                    <div className="timeline-insight-protocol__labels">
                                        <span
                                            className={`timeline-protocol timeline-protocol--${getProtocolTone(
                                                protocol.name
                                            )}`}
                                        >
                                            {
                                                protocol.name
                                            }
                                        </span>

                                        <span>
                                            {formatCount(
                                                protocol.count,
                                                "event"
                                            )}
                                        </span>
                                    </div>

                                    <span className="timeline-insight-protocol__track">
                                        <span
                                            className={`timeline-insight-protocol__fill timeline-insight-protocol__fill--${getProtocolTone(
                                                protocol.name
                                            )}`}
                                            style={{
                                                width: `${protocol.percentage}%`,
                                            }}
                                        />
                                    </span>
                                </div>
                            )
                        )}
                    </div>
                </section>

                <section className="timeline-insights__section">
                    <h4>
                        Top communication
                        pairs
                    </h4>

                    <div className="timeline-insights__pairs">
                        {insights.pairs
                            .slice(0, 4)
                            .map(
                                (
                                    pair,
                                    index
                                ) => (
                                    <div
                                        key={
                                            pair.key
                                        }
                                        className="timeline-insight-pair"
                                    >
                                        <span className="timeline-insight-pair__rank">
                                            {index +
                                                1}
                                        </span>

                                        <div>
                                            <p>
                                                {
                                                    pair.endpointA
                                                }{" "}
                                                {pair.arrow}{" "}
                                                {
                                                    pair.endpointB
                                                }
                                            </p>

                                            <span>
                                                {formatCount(
                                                    pair.count,
                                                    "event"
                                                )}{" "}
                                                ·{" "}
                                                {pair.protocols.join(
                                                    ", "
                                                )}
                                            </span>
                                        </div>
                                    </div>
                                )
                            )}
                    </div>
                </section>
            </div>
        </div>
    );
}

function InsightMetric({
    label,
    value,
}: {
    label: string;
    value: string;
}) {
    return (
        <div className="timeline-insight-metric">
            <span>{label}</span>
            <strong>{value}</strong>
        </div>
    );
}

function TimelineEventRow({
    event,
    raw = false,
}: {
    event: TimelineEvent;
    raw?: boolean;
}) {
    const protocol =
        event.protocol ||
        "Unknown";

    const tone =
        getProtocolTone(
            protocol
        );

    return (
        <div
            className={`timeline-event ${
                raw
                    ? "timeline-event--raw"
                    : ""
            }`}
        >
            <time className="timeline-event__time">
                {formatTimestamp(
                    event.timestamp
                )}
            </time>

            <div className="timeline-event__content">
                <div className="timeline-event__heading">
                    <p>{getTimelineEventTitle(event)}</p>

                    {!raw && (
                        <span
                            className={`timeline-protocol timeline-protocol--${tone}`}
                        >
                            {protocol}
                        </span>
                    )}
                </div>

                <p className="timeline-event__description">
                    {getTimelineEventDescription(event)}
                </p>

                <p className="timeline-event__route">
                    {event.source_ip} →{" "}
                    {
                        event.destination_ip
                    }
                </p>
            </div>

            {raw && (
                <span
                    className={`timeline-event__protocol timeline-protocol timeline-protocol--${tone}`}
                >
                    {protocol}
                </span>
            )}
        </div>
    );
}

function ModeButton({
    active,
    onClick,
    children,
}: {
    active: boolean;
    onClick(): void;
    children: ReactNode;
}) {
    return (
        <button
            type="button"
            onClick={onClick}
            className={`timeline-mode-button ${
                active
                    ? "timeline-mode-button--active"
                    : ""
            }`}
        >
            {children}
        </button>
    );
}

function buildTimelineWindows(
    events: TimelineEvent[],
    firstTimestamp: number,
    bucketSeconds: number
): TimelineWindow[] {
    if (
        events.length === 0 ||
        firstTimestamp <= 0
    ) {
        return [];
    }

    const buckets = new Map<
        number,
        TimelineEvent[]
    >();

    for (const event of [
        ...events,
    ].sort(
        (a, b) =>
            a.timestamp -
            b.timestamp
    )) {
        const bucket = Math.max(
            0,
            Math.floor(
                (event.timestamp -
                    firstTimestamp) /
                    bucketSeconds
            )
        );

        const current =
            buckets.get(bucket) ?? [];

        current.push(event);

        buckets.set(
            bucket,
            current
        );
    }

    return [...buckets.entries()]
        .sort(([a], [b]) => a - b)
        .map(
            ([
                bucket,
                bucketEvents,
            ]) => {
                const startOffset =
                    bucket *
                    bucketSeconds;

                const endOffset =
                    startOffset +
                    bucketSeconds;

                return {
                    key: `${bucket}-${startOffset}-${endOffset}`,
                    startOffset,
                    endOffset,
                    events:
                        bucketEvents,
                };
            }
        );
}

function countProtocols(
    events: TimelineEvent[]
) {
    return events.reduce<
        Record<string, number>
    >((counts, event) => {
        const protocol =
            event.protocol ||
            "Unknown";

        counts[protocol] =
            (counts[protocol] ??
                0) + 1;

        return counts;
    }, {});
}

function summarizeProtocols(
    counts: Record<string, number>
) {
    const entries = Object.entries(
        counts
    ).sort((a, b) => b[1] - a[1]);

    const top = entries
        .slice(0, 3)
        .map(
            ([protocol, count]) =>
                `${formatNumber(
                    count
                )} ${protocol}`
        );

    const otherCount = entries
        .slice(3)
        .reduce(
            (
                total,
                [, count]
            ) => total + count,
            0
        );

    if (otherCount > 0) {
        top.push(
            `${formatNumber(
                otherCount
            )} other`
        );
    }

    return top.join(" · ");
}

function formatWindow(
    startSeconds: number,
    endSeconds: number
) {
    return `${formatClock(
        startSeconds
    )}–${formatClock(endSeconds)}`;
}

function formatClock(
    seconds: number
) {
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

function buildWindowInsights(
    events: TimelineEvent[]
) {
    const protocolCounts =
        countProtocols(events);

    const protocols =
        Object.entries(
            protocolCounts
        )
            .sort(
                (a, b) =>
                    b[1] - a[1]
            )
            .map(
                ([
                    name,
                    count,
                ]) => ({
                    name,
                    count,

                    percentage:
                        (count /
                            Math.max(
                                events.length,
                                1
                            )) *
                        100,
                })
            );

    const endpoints = new Set<string>();

    const pairMap = new Map<
        string,
        {
            key: string;
            endpointA: string;
            endpointB: string;
            count: number;
            forwardCount: number;
            reverseCount: number;
            protocols: Set<string>;
        }
    >();

    for (const event of events) {
        const source =
            event.source_ip ||
            "Unknown";

        const destination =
            event.destination_ip ||
            "Unknown";

        endpoints.add(source);
        endpoints.add(destination);

        const sortedEndpoints = [
            source,
            destination,
        ].sort();

        const key =
            sortedEndpoints.join(
                "|||"
            );

        const current =
            pairMap.get(key) ?? {
                key,

                // Keep the first observed direction for display. The
                // canonical key still groups both directions together.
                endpointA: source,

                endpointB: destination,

                count: 0,

                forwardCount: 0,

                reverseCount: 0,

                protocols:
                    new Set<string>(),
            };

        current.count += 1;

        if (
            source === current.endpointA &&
            destination === current.endpointB
        ) {
            current.forwardCount += 1;
        } else if (
            source === current.endpointB &&
            destination === current.endpointA
        ) {
            current.reverseCount += 1;
        } else {
            // Same-address traffic cannot be disambiguated at IP-pair level.
            current.forwardCount += 1;
        }

        current.protocols.add(
            event.protocol ||
                "Unknown"
        );

        pairMap.set(
            key,
            current
        );
    }

    const pairs = [
        ...pairMap.values(),
    ]
        .sort(
            (a, b) =>
                b.count -
                a.count
        )
        .map((pair) => ({
            ...pair,

            arrow:
                pair.endpointA === pair.endpointB ||
                pair.reverseCount > 0
                    ? "↔"
                    : "→",

            protocols: [
                ...pair.protocols,
            ],
        }));

    const timestamps =
        events
            .map(
                (event) =>
                    event.timestamp
            )
            .sort(
                (a, b) => a - b
            );

    const span =
        timestamps.length > 1
            ? timestamps[
                  timestamps.length -
                      1
              ] - timestamps[0]
            : 0;

    const dominantProtocol =
        protocols[0];

    const dominantPair =
        pairs[0];

    const headline =
        dominantProtocol
            ? dominantProtocol.name === "CMP over HTTP"
                ? `${formatCount(
                      dominantProtocol.count,
                      "event"
                  )} in this bucket belonged to a flow classified as CMP over HTTP.`
                : dominantProtocol.count === events.length
                  ? `All ${formatNumber(events.length)} events in this bucket were classified as ${dominantProtocol.name}.`
                  : `${dominantProtocol.name} accounted for ${formatNumber(
                        dominantProtocol.count
                    )} of ${formatNumber(events.length)} events in this bucket.`
            : "Activity was observed in this bucket.";

    const description = [
        `${formatCount(
            events.length,
            "event"
        )} involved ${formatCount(
            endpoints.size,
            "address entity",
            "address entities"
        )} across ${formatCount(
            pairs.length,
            "IP pair"
        )}.`,

        dominantPair
            ? `The busiest pair was ${dominantPair.endpointA} ${dominantPair.arrow} ${dominantPair.endpointB}, responsible for ${formatNumber(
                  dominantPair.count
              )} ${dominantPair.count === 1 ? "event" : "events"}.`
            : "",
    ]
        .filter(Boolean)
        .join(" ");

    return {
        protocols,
        endpointCount:
            endpoints.size,
        pairs,
        span,
        headline,
        description,
    };
}

function formatEventSpan(
    seconds: number
) {
    if (seconds < 1) {
        return `${Math.round(
            seconds * 1000
        )} ms`;
    }

    if (seconds < 60) {
        return `${seconds.toFixed(
            seconds < 10 ? 1 : 0
        )} s`;
    }

    const minutes =
        Math.floor(seconds / 60);

    const remainingSeconds =
        Math.round(seconds % 60);

    return `${minutes}m ${remainingSeconds}s`;
}

function getProtocolTone(
    protocol: string
) {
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

    if (normalized === "ICMP") {
        return "green";
    }

    if (
        normalized === "UDP" ||
        normalized === "TCP"
    ) {
        return "orange";
    }

    if (
        normalized === "UNKNOWN"
    ) {
        return "red";
    }

    return "slate";
}
