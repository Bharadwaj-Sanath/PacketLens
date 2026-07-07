import { useEffect, useMemo, useRef, useState } from "react";
import { ChevronDown, Search } from "lucide-react";
import {
    Link,
    useSearchParams,
} from "react-router-dom";

import PageState from "../components/common/PageState";
import { useCaptureData } from "../hooks/useCaptureData";
import type { Conversation } from "../types/analysis";
import {
    explainConversation,
    formatConversationPair,
    formatEndpoint,
    getConversationArrow,
    getConversationStatus,
    getFirstObservedDirection,
    type ConversationStatus,
} from "../utils/captureInsights";
import {
    formatBytes,
    formatCount,
    formatDuration,
    formatNumber,
} from "../utils/format";

type SortKey = "bytes" | "packets" | "duration" | "protocol";

type DisplayStatus = ConversationStatus | "Unknown";
type StatusFilter = "all" | DisplayStatus;

const DEFAULT_PAGE_SIZE = 10;
const ALL_ROWS = 1_000_000;

export default function ConversationsPage() {
    const { analysis, conversations } = useCaptureData();
    const [searchParams] = useSearchParams();

    const requestedSource = searchParams.get("source") ?? "";
    const requestedDestination = searchParams.get("destination") ?? "";
    const requestedProtocol = searchParams.get("protocol") ?? "all";

    const [query, setQuery] = useState(
        searchParams.get("device") ?? ""
    );

    const [protocol, setProtocol] = useState(requestedProtocol);

    const [statusFilter, setStatusFilter] =
        useState<StatusFilter>(() =>
            parseStatusFilter(
                searchParams.get("status")
            )
        );

    const [sortKey, setSortKey] =
        useState<SortKey>("bytes");

    const [expandedRows, setExpandedRows] =
        useState<Set<string>>(new Set());

    const [pageSize, setPageSize] =
        useState(DEFAULT_PAGE_SIZE);

    const defaultExpandedSet = useRef(false);

    const conversationList = useMemo(
        () => conversations.data ?? [],
        [conversations.data]
    );

    const protocols = useMemo(
        () =>
            [
                ...new Set(
                    conversationList.map(
                        (item) => item.protocol
                    )
                ),
            ]
                .filter(Boolean)
                .sort(),
        [conversationList]
    );

    const filtered = useMemo(() => {
        const normalizedQuery = query
            .trim()
            .toLowerCase();

        return conversationList
            .filter((conversation) => {
                const searchable = `
                    ${conversation.source_ip}
                    ${conversation.destination_ip}
                    ${conversation.protocol}
                    ${conversation.source_port ?? ""}
                    ${conversation.destination_port ?? ""}
                `.toLowerCase();

                const status =
                    getTransparentStatus(conversation);

                const matchesSearch =
                    searchable.includes(normalizedQuery);

                const matchesProtocol =
                    protocol === "all" ||
                    conversation.protocol === protocol;

                const matchesStatus =
                    statusFilter === "all" ||
                    status === statusFilter;

                const matchesRequestedPair =
                    !requestedSource ||
                    !requestedDestination ||
                    (conversation.source_ip === requestedSource &&
                        conversation.destination_ip === requestedDestination) ||
                    (conversation.source_ip === requestedDestination &&
                        conversation.destination_ip === requestedSource);

                return (
                    matchesSearch &&
                    matchesProtocol &&
                    matchesStatus &&
                    matchesRequestedPair
                );
            })
            .sort((a, b) =>
                compareConversations(a, b, sortKey)
            );
    }, [
        conversationList,
        statusFilter,
        protocol,
        query,
        requestedDestination,
        requestedSource,
        sortKey,
    ]);

    useEffect(() => {
        if (
            defaultExpandedSet.current ||
            filtered.length === 0
        ) {
            return;
        }

        defaultExpandedSet.current = true;

        setExpandedRows(
            new Set([
                getConversationKey(filtered[0]),
            ])
        );
    }, [filtered]);

    if (!analysis) {
        return (
            <PageState title="Upload a capture first">
                Flows are reconstructed from the latest uploaded capture.
            </PageState>
        );
    }

    function resetRows() {
        setPageSize(DEFAULT_PAGE_SIZE);
    }

    function toggleRow(key: string) {
        setExpandedRows((current) => {
            if (current.has(key)) {
                return new Set();
            }

            return new Set([key]);
        });
    }

    return (
        <div className="connections-page">
            <header className="connections-page__header">
                <p className="connections-page__kicker">
                    FLOW ANALYSIS
                </p>

                <h1 className="connections-page__title">
                    Flows
                </h1>

                <p className="connections-page__description">
                    {formatCount(
                        conversationList.length,
                        "reconstructed flow"
                    )}. Direction arrows reflect the traffic actually observed.
                    Expand a row to inspect its evidence.
                </p>
            </header>

            <ConnectionsToolbar
                query={query}
                setQuery={(value) => {
                    setQuery(value);
                    resetRows();
                }}
                protocol={protocol}
                setProtocol={(value) => {
                    setProtocol(value);
                    resetRows();
                }}
                protocols={protocols}
                statusFilter={statusFilter}
                setStatusFilter={(value) => {
                    setStatusFilter(value);
                    resetRows();
                }}
                sortKey={sortKey}
                setSortKey={setSortKey}
                pageSize={pageSize}
                setPageSize={setPageSize}
            />

            <section className="connections-table-card">
                <div className="connections-table__header">
                    <span>FLOW</span>
                    <span>PROTOCOL</span>
                    <span>BYTES</span>
                    <span>PACKETS</span>
                    <span>DURATION</span>
                    <span>STATUS</span>
                </div>

                <div className="connections-table__body">
                    {filtered.length === 0 ? (
                        <div className="connections-table__empty">
                            No flows match the
                            current filters.
                        </div>
                    ) : (
                        filtered
                            .slice(0, pageSize)
                            .map((conversation) => {
                                const key =
                                    getConversationKey(
                                        conversation
                                    );

                                return (
                                    <ConnectionRow
                                        key={key}
                                        conversation={
                                            conversation
                                        }
                                        expanded={expandedRows.has(
                                            key
                                        )}
                                        onToggle={() =>
                                            toggleRow(
                                                key
                                            )
                                        }
                                    />
                                );
                            })
                    )}
                </div>
            </section>

            <footer className="connections-page__footer">
                <p>
                    Showing{" "}
                    {formatNumber(
                        Math.min(
                            pageSize,
                            filtered.length
                        )
                    )}{" "}
                    of{" "}
                    {formatCount(
                        filtered.length,
                        "flow"
                    )}
                </p>

            </footer>

            {conversations.isFetching && (
                <p className="connections-page__refreshing">
                    Refreshing full flows...
                </p>
            )}
        </div>
    );
}

function ConnectionsToolbar({
    query,
    setQuery,
    protocol,
    setProtocol,
    protocols,
    statusFilter,
    setStatusFilter,
    sortKey,
    setSortKey,
    pageSize,
    setPageSize,
}: {
    query: string;
    setQuery(value: string): void;

    protocol: string;
    setProtocol(value: string): void;

    protocols: string[];

    statusFilter: StatusFilter;
    setStatusFilter(value: StatusFilter): void;

    sortKey: SortKey;
    setSortKey(value: SortKey): void;

    pageSize: number;
    setPageSize(value: number): void;
}) {
    return (
        <div className="connections-toolbar">
            <label className="connections-toolbar__search">
                <Search
                    size={17}
                    strokeWidth={1.8}
                />

                <input
                    value={query}
                    onChange={(event) =>
                        setQuery(
                            event.target.value
                        )
                    }
                    placeholder="Search IP, port, or protocol"
                    aria-label="Search flows"
                />
            </label>

            <select
                value={protocol}
                onChange={(event) =>
                    setProtocol(
                        event.target.value
                    )
                }
                className="connections-toolbar__control"
                aria-label="Filter by protocol"
            >
                <option value="all">
                    All protocols
                </option>

                {protocols.map((item) => (
                    <option
                        key={item}
                        value={item}
                    >
                        {item}
                    </option>
                ))}
            </select>

            <select
                value={statusFilter}
                onChange={(event) =>
                    setStatusFilter(
                        event.target
                            .value as StatusFilter
                    )
                }
                className="connections-toolbar__control"
                aria-label="Filter by status"
            >
                <option value="all">
                    All status
                </option>

                <option value="No rule triggered">
                    No rule triggered
                </option>

                <option value="Review">
                    Review
                </option>

                <option value="High packet count">
                    High packet count
                </option>

                <option value="Unknown">
                    Unknown
                </option>
            </select>

            <select
                value={sortKey}
                onChange={(event) =>
                    setSortKey(
                        event.target
                            .value as SortKey
                    )
                }
                className="connections-toolbar__control"
                aria-label="Sort flows"
            >
                <option value="bytes">
                    Sort by bytes
                </option>

                <option value="packets">
                    Sort by packets
                </option>

                <option value="duration">
                    Sort by duration
                </option>

                <option value="protocol">
                    Sort by protocol
                </option>
            </select>

            <select
                value={pageSize}
                onChange={(event) =>
                    setPageSize(Number(event.target.value))
                }
                className="connections-toolbar__control"
                aria-label="Flows per page"
            >
                <option value={10}>Show 10</option>
                <option value={25}>Show 25</option>
                <option value={50}>Show 50</option>
                <option value={ALL_ROWS}>Show all</option>
            </select>
        </div>
    );
}

function ConnectionRow({
    conversation,
    expanded,
    onToggle,
}: {
    conversation: Conversation;
    expanded: boolean;
    onToggle(): void;
}) {
    const status =
        getTransparentStatus(conversation);

    const firstObservedDirection =
        getFirstObservedDirection(
            conversation
        );

    return (
        <article
            className={`connection-row ${
                expanded
                    ? "connection-row--expanded"
                    : ""
            }`}
        >
            <button
                type="button"
                onClick={onToggle}
                aria-expanded={expanded}
                className="connection-row__summary"
            >
                <div className="connection-row__endpoint">
                    <ChevronDown
                        size={16}
                        strokeWidth={1.8}
                        className={`connection-row__chevron ${
                            expanded
                                ? "connection-row__chevron--expanded"
                                : ""
                        }`}
                    />

                    <span className="connection-row__source">
                        {formatEndpoint(
                            conversation.source_ip,
                            conversation.source_port
                        )}
                    </span>

                    <span className="connection-row__arrow">
                        {getConversationArrow(conversation)}
                    </span>

                    <span className="connection-row__destination">
                        {formatEndpoint(
                            conversation.destination_ip,
                            conversation.destination_port
                        )}
                    </span>

                    <span className="connection-row__mobile-meta">
                        {conversation.protocol ||
                            "Unknown"}{" "}
                        ·{" "}
                        {formatBytes(
                            conversation.total_bytes
                        )}{" "}
                        ·{" "}
                        {formatCount(
                            conversation.packet_count,
                            "packet"
                        )}
                    </span>
                </div>

                <span className="connection-row__protocol">
                    {conversation.protocol ||
                        "Unknown"}
                </span>

                <span className="connection-row__bytes">
                    {formatBytes(
                        conversation.total_bytes
                    )}
                </span>

                <span className="connection-row__packets">
                    {formatNumber(
                        conversation.packet_count
                    )}
                </span>

                <span className="connection-row__duration">
                    {formatDuration(
                        conversation.duration
                    )}
                </span>

                <StatusBadge status={status} />
            </button>

            {expanded && (
                <div className="connection-row__details">
                    <p className="connection-row__explanation">
                        {buildConnectionExplanation(
                            conversation,
                            status
                        )}
                    </p>

                    <div className="connection-row__details-footer">
                        <div className="connection-row__facts">
                            <Detail
                                label="First observed"
                                value={firstObservedDirection}
                            />

                            {(conversation.source_port !== null ||
                                conversation.destination_port !== null) && (
                                <Detail
                                    label="Socket pair"
                                    value={formatConversationPair(conversation)}
                                />
                            )}

                            <Detail
                                label="Direction observed"
                                value={`${conversation.directionality} · ${formatNumber(
                                    conversation.forward_packet_count
                                )} forward / ${formatNumber(
                                    conversation.reverse_packet_count
                                )} reverse`}
                            />

                            <Detail
                                label="Duration"
                                value={formatDuration(
                                    conversation.duration
                                )}
                            />
                        </div>

                        <Link
                            to={buildTimelineLink(
                                conversation
                            )}
                            className="connection-row__packets-button"
                        >
                            View packets
                        </Link>
                    </div>
                </div>
            )}
        </article>
    );
}

function StatusBadge({
    status,
}: {
    status: DisplayStatus;
}) {
    return (
        <span
            className={`connection-status connection-status--${status
                .toLowerCase()
                .replace(/\s+/g, "-")}`}
        >
            {status}
        </span>
    );
}

function Detail({
    label,
    value,
}: {
    label: string;
    value: string;
}) {
    return (
        <div className="connection-detail">
            <p>{label}</p>
            <strong>{value}</strong>
        </div>
    );
}

function buildConnectionExplanation(
    conversation: Conversation,
    status: DisplayStatus
) {
    if (status === "High packet count") {
        return `${explainConversation(
            conversation
        )} The flow met the current threshold of 1,000 packets. This is an informational packet-count threshold, not a security verdict.`;
    }

    if (status === "Review") {
        return `${explainConversation(
            conversation
        )} The port-associated label is in the configured review set. That does not prove the named application protocol or malicious activity.`;
    }

    return explainConversation(conversation);
}

function getTransparentStatus(
    conversation: Conversation
): DisplayStatus {
    if (!conversation.protocol) {
        return "Unknown";
    }

    return getConversationStatus(conversation);
}

function getConversationKey(
    conversation: Conversation
) {
    return [
        conversation.source_ip,
        conversation.source_port ?? "none",
        conversation.destination_ip,
        conversation.destination_port ?? "none",
        conversation.protocol || "Unknown",
        conversation.start_time,
    ].join("-");
}

function compareConversations(
    a: Conversation,
    b: Conversation,
    sortKey: SortKey
) {
    if (sortKey === "bytes") {
        return b.total_bytes - a.total_bytes;
    }

    if (sortKey === "packets") {
        return b.packet_count - a.packet_count;
    }

    if (sortKey === "duration") {
        return b.duration - a.duration;
    }

    return a.protocol.localeCompare(
        b.protocol
    );
}

function parseStatusFilter(
    value: string | null
): StatusFilter {
    if (
        value === "No rule triggered" ||
        value === "Review" ||
        value === "High packet count" ||
        value === "Unknown"
    ) {
        return value;
    }

    return "all";
}

function buildTimelineLink(
    conversation: Conversation
) {
    const search = new URLSearchParams({
        source:
            conversation.source_ip,

        destination:
            conversation.destination_ip,

        protocol:
            conversation.protocol ||
            "Unknown",

        mode: "raw",
    });

    return `/timeline?${search.toString()}`;
}
