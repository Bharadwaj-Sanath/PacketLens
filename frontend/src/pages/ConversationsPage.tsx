import { useEffect, useMemo, useRef, useState } from "react";
import { ChevronDown, Search } from "lucide-react";
import {
    Link,
    useSearchParams,
} from "react-router-dom";

import PageState from "../components/common/PageState";
import { useCaptureData } from "../hooks/useCaptureData";
import type { Conversation, Device } from "../types/analysis";
import {
    explainConversation,
    formatEndpoint,
    getConversationDirection,
    getConversationHealth,
} from "../utils/captureInsights";
import {
    formatBytes,
    formatDuration,
    formatNumber,
} from "../utils/format";

type SortKey = "bytes" | "packets" | "duration" | "protocol";

type HealthFilter =
    | "all"
    | "Healthy"
    | "Review"
    | "Noisy"
    | "Unknown";

type ConversationStatus = Exclude<HealthFilter, "all">;

const INITIAL_ROWS = 9;

export default function ConversationsPage() {
    const { analysis, conversations, devices } = useCaptureData();
    const [searchParams] = useSearchParams();

    const [query, setQuery] = useState(
        searchParams.get("device") ?? ""
    );

    const [protocol, setProtocol] = useState("all");

    const [health, setHealth] =
        useState<HealthFilter>(() =>
            parseHealthFilter(
                searchParams.get("status")
            )
        );

    const [sortKey, setSortKey] =
        useState<SortKey>("bytes");

    const [expandedRows, setExpandedRows] =
        useState<Set<string>>(new Set());

    const [visibleRows, setVisibleRows] =
        useState(INITIAL_ROWS);

    const defaultExpandedSet = useRef(false);

    const conversationList = useMemo(
        () => conversations.data ?? [],
        [conversations.data]
    );

    const deviceList = useMemo(
        () => devices.data ?? [],
        [devices.data]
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
                    health === "all" ||
                    status === health;

                return (
                    matchesSearch &&
                    matchesProtocol &&
                    matchesStatus
                );
            })
            .sort((a, b) =>
                compareConversations(a, b, sortKey)
            );
    }, [
        conversationList,
        health,
        protocol,
        query,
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
                Connections are reconstructed from the
                latest uploaded PCAP.
            </PageState>
        );
    }

    function resetRows() {
        setVisibleRows(INITIAL_ROWS);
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
                    Connections
                </h1>

                <p className="connections-page__description">
                    {formatNumber(
                        conversationList.length
                    )}{" "}
                    reconstructed communication sessions.
                    Expand only the rows you need.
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
                health={health}
                setHealth={(value) => {
                    setHealth(value);
                    resetRows();
                }}
                sortKey={sortKey}
                setSortKey={setSortKey}
            />

            <section className="connections-table-card">
                <div className="connections-table__header">
                    <span>CONNECTION</span>
                    <span>PROTOCOL</span>
                    <span>BYTES</span>
                    <span>PACKETS</span>
                    <span>DURATION</span>
                    <span>STATUS</span>
                </div>

                <div className="connections-table__body">
                    {filtered.length === 0 ? (
                        <div className="connections-table__empty">
                            No connections match the
                            current filters.
                        </div>
                    ) : (
                        filtered
                            .slice(0, visibleRows)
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
                                        devices={
                                            deviceList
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
                            visibleRows,
                            filtered.length
                        )
                    )}{" "}
                    of{" "}
                    {formatNumber(filtered.length)}{" "}
                    connections
                </p>

                {filtered.length > visibleRows && (
                    <button
                        type="button"
                        onClick={() =>
                            setVisibleRows(
                                (current) =>
                                    current +
                                    INITIAL_ROWS
                            )
                        }
                        className="connections-page__load-button"
                    >
                        Load more
                    </button>
                )}
            </footer>

            {conversations.isFetching && (
                <p className="connections-page__refreshing">
                    Refreshing full conversations...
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
    health,
    setHealth,
    sortKey,
    setSortKey,
}: {
    query: string;
    setQuery(value: string): void;

    protocol: string;
    setProtocol(value: string): void;

    protocols: string[];

    health: HealthFilter;
    setHealth(value: HealthFilter): void;

    sortKey: SortKey;
    setSortKey(value: SortKey): void;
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
                    aria-label="Search connections"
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
                value={health}
                onChange={(event) =>
                    setHealth(
                        event.target
                            .value as HealthFilter
                    )
                }
                className="connections-toolbar__control"
                aria-label="Filter by status"
            >
                <option value="all">
                    All status
                </option>

                <option value="Healthy">
                    Healthy
                </option>

                <option value="Review">
                    Review
                </option>

                <option value="Noisy">
                    Noisy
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
                aria-label="Sort connections"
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
        </div>
    );
}

function ConnectionRow({
    conversation,
    devices,
    expanded,
    onToggle,
}: {
    conversation: Conversation;
    devices: Device[];
    expanded: boolean;
    onToggle(): void;
}) {
    const status =
        getTransparentStatus(conversation);

    const direction =
        getConversationDirection(
            conversation,
            devices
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
                        →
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
                        {formatNumber(
                            conversation.packet_count
                        )}{" "}
                        packets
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
                                label="Direction"
                                value={direction}
                            />

                            <Detail
                                label="Ports"
                                value={`${
                                    conversation.source_port ??
                                    "n/a"
                                } → ${
                                    conversation.destination_port ??
                                    "n/a"
                                }`}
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
    status: ConversationStatus;
}) {
    return (
        <span
            className={`connection-status connection-status--${status.toLowerCase()}`}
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
    status: ConversationStatus
) {
    const normalizedProtocol =
        conversation.protocol.toUpperCase();

    if (
        status === "Noisy" &&
        (normalizedProtocol === "HTTPS" ||
            normalizedProtocol === "TLS")
    ) {
        return "Encrypted web traffic with sustained transfer volume. Marked noisy because it carries a large packet and byte total in the capture.";
    }

    if (status === "Review") {
        return `${explainConversation(
            conversation
        )} This protocol is marked for review by the transparent heuristic rules.`;
    }

    return explainConversation(conversation);
}

function getTransparentStatus(
    conversation: Conversation
): ConversationStatus {
    if (!conversation.protocol) {
        return "Unknown";
    }

    return getConversationHealth(conversation);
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

function parseHealthFilter(
    value: string | null
): HealthFilter {
    if (
        value === "Healthy" ||
        value === "Review" ||
        value === "Noisy" ||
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
