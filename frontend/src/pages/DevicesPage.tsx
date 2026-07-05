import { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Search } from "lucide-react";

import PageState from "../components/common/PageState";
import { useCaptureData } from "../hooks/useCaptureData";
import type { Conversation, Device } from "../types/analysis";
import {
    formatBytes,
    formatDuration,
    formatNumber,
} from "../utils/format";

type SortKey =
    | "traffic"
    | "packets"
    | "sent"
    | "received"
    | "ip";

const INITIAL_VISIBLE_ROWS = 10;
const DEFAULT_PAGE_SIZE = 25;

export default function DevicesPage() {
    const {
        analysis,
        devices,
        conversations,
    } = useCaptureData();

    const [searchParams] = useSearchParams();

    const [query, setQuery] = useState("");
    const [protocol, setProtocol] =
        useState("all");

    const [sortKey, setSortKey] =
        useState<SortKey>("traffic");

    const [selectedIp, setSelectedIp] =
        useState<string | null>(
            searchParams.get("device")
        );

    const [visibleRows, setVisibleRows] =
        useState(INITIAL_VISIBLE_ROWS);

    const [pageSize, setPageSize] =
        useState(DEFAULT_PAGE_SIZE);

    const deviceList = useMemo(
        () => devices.data ?? [],
        [devices.data]
    );

    const conversationList = useMemo(
        () => conversations.data ?? [],
        [conversations.data]
    );

    const totalTraffic = useMemo(
        () =>
            deviceList.reduce(
                (total, device) =>
                    total +
                    device.bytes_sent +
                    device.bytes_received,
                0
            ),
        [deviceList]
    );

    const protocols = useMemo(
        () =>
            [
                ...new Set(
                    deviceList.flatMap(
                        (device) =>
                            device.protocols
                    )
                ),
            ]
                .filter(Boolean)
                .sort(),
        [deviceList]
    );

    const filteredDevices = useMemo(() => {
        const normalizedQuery = query
            .trim()
            .toLowerCase();

        return deviceList
            .filter((device) => {
                const matchesSearch =
                    device.ip_address
                        .toLowerCase()
                        .includes(
                            normalizedQuery
                        );

                const matchesProtocol =
                    protocol === "all" ||
                    device.protocols.includes(
                        protocol
                    );

                return (
                    matchesSearch &&
                    matchesProtocol
                );
            })
            .sort((a, b) =>
                compareDevices(
                    a,
                    b,
                    sortKey
                )
            );
    }, [
        deviceList,
        protocol,
        query,
        sortKey,
    ]);

    const selectedDevice = selectedIp
        ? filteredDevices.find(
              (device) =>
                  device.ip_address ===
                  selectedIp
          ) ?? filteredDevices[0]
        : filteredDevices[0];

    const selectedConversations =
        useMemo(() => {
            if (!selectedDevice) {
                return [];
            }

            return conversationList.filter(
                (conversation) =>
                    conversation.source_ip ===
                        selectedDevice.ip_address ||
                    conversation.destination_ip ===
                        selectedDevice.ip_address
            );
        }, [
            conversationList,
            selectedDevice,
        ]);

    if (!analysis) {
        return (
            <PageState title="Upload a capture first">
                Devices are built from the
                latest uploaded PCAP.
            </PageState>
        );
    }

    const remainingRows = Math.max(
        filteredDevices.length -
            visibleRows,
        0
    );

    const requestedIncrease =
        visibleRows < pageSize
            ? pageSize - visibleRows
            : pageSize;

    const nextRowCount = Math.min(
        requestedIncrease,
        remainingRows
    );

    return (
        <div className="devices-page">
            <header className="devices-page__header">
                <p className="devices-page__kicker">
                    INVENTORY
                </p>

                <h1 className="devices-page__title">
                    Devices
                </h1>

                <p className="devices-page__description">
                    {formatNumber(
                        deviceList.length
                    )}{" "}
                    discovered hosts from{" "}
                    {analysis.filename}. Select a
                    row to inspect traffic and
                    activity.
                </p>
            </header>

            <DeviceToolbar
                query={query}
                setQuery={(value) => {
                    setQuery(value);
                    setVisibleRows(
                        INITIAL_VISIBLE_ROWS
                    );
                }}
                protocol={protocol}
                setProtocol={(value) => {
                    setProtocol(value);
                    setVisibleRows(
                        INITIAL_VISIBLE_ROWS
                    );
                }}
                protocols={protocols}
                sortKey={sortKey}
                setSortKey={setSortKey}
                pageSize={pageSize}
                setPageSize={(next) => {
                    setPageSize(next);

                    setVisibleRows(
                        Math.min(
                            INITIAL_VISIBLE_ROWS,
                            next
                        )
                    );
                }}
            />

            <div className="devices-page__layout">
                <section className="devices-table-card">
                    <div className="devices-table__header">
                        <span>DEVICE</span>
                        <span>SCOPE</span>
                        <span>PROTOCOLS</span>

                        <span className="devices-table__numeric-heading">
                            PACKETS
                        </span>

                        <span>TRAFFIC</span>
                    </div>

                    <div className="devices-table__body">
                        {filteredDevices.length ===
                        0 ? (
                            <div className="devices-table__empty">
                                No devices match
                                the current
                                filters.
                            </div>
                        ) : (
                            filteredDevices
                                .slice(
                                    0,
                                    visibleRows
                                )
                                .map(
                                    (
                                        device
                                    ) => (
                                        <DeviceRow
                                            key={
                                                device.ip_address
                                            }
                                            device={
                                                device
                                            }
                                            selected={
                                                selectedDevice?.ip_address ===
                                                device.ip_address
                                            }
                                            totalTraffic={
                                                totalTraffic
                                            }
                                            onSelect={() =>
                                                setSelectedIp(
                                                    device.ip_address
                                                )
                                            }
                                        />
                                    )
                                )
                        )}
                    </div>

                    <footer className="devices-table__footer">
                        <p>
                            Showing{" "}
                            {formatNumber(
                                Math.min(
                                    visibleRows,
                                    filteredDevices.length
                                )
                            )}{" "}
                            of{" "}
                            {formatNumber(
                                filteredDevices.length
                            )}{" "}
                            devices
                        </p>

                        {remainingRows > 0 && (
                            <button
                                type="button"
                                onClick={() =>
                                    setVisibleRows(
                                        (
                                            count
                                        ) =>
                                            count +
                                            nextRowCount
                                    )
                                }
                                className="devices-table__more-button"
                            >
                                Show{" "}
                                {formatNumber(
                                    nextRowCount
                                )}{" "}
                                more
                            </button>
                        )}
                    </footer>

                    {devices.isFetching && (
                        <p className="devices-table__refreshing">
                            Refreshing full
                            device profiles...
                        </p>
                    )}
                </section>

                <DeviceProfile
                    device={selectedDevice}
                    totalTraffic={
                        totalTraffic
                    }
                    allDevices={deviceList}
                    conversations={
                        selectedConversations
                    }
                />
            </div>
        </div>
    );
}

function DeviceToolbar({
    query,
    setQuery,
    protocol,
    setProtocol,
    protocols,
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

    sortKey: SortKey;
    setSortKey(value: SortKey): void;

    pageSize: number;
    setPageSize(value: number): void;
}) {
    return (
        <div className="devices-toolbar">
            <label className="devices-toolbar__search">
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
                    placeholder="Search IP address"
                    aria-label="Search IP address"
                />
            </label>

            <select
                value={protocol}
                onChange={(event) =>
                    setProtocol(
                        event.target.value
                    )
                }
                className="devices-toolbar__control"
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
                value={sortKey}
                onChange={(event) =>
                    setSortKey(
                        event.target
                            .value as SortKey
                    )
                }
                className="devices-toolbar__control"
                aria-label="Sort devices"
            >
                <option value="traffic">
                    Sort by traffic
                </option>

                <option value="packets">
                    Sort by packets
                </option>

                <option value="sent">
                    Sort by sent
                </option>

                <option value="received">
                    Sort by received
                </option>

                <option value="ip">
                    Sort by IP
                </option>
            </select>

            <select
                value={pageSize}
                onChange={(event) =>
                    setPageSize(
                        Number(
                            event.target.value
                        )
                    )
                }
                className="devices-toolbar__control devices-toolbar__control--rows"
                aria-label="Rows per page"
            >
                <option value={25}>
                    Show 25
                </option>

                <option value={50}>
                    Show 50
                </option>

                <option value={100}>
                    Show 100
                </option>
            </select>
        </div>
    );
}

function DeviceRow({
    device,
    selected,
    totalTraffic,
    onSelect,
}: {
    device: Device;
    selected: boolean;
    totalTraffic: number;
    onSelect(): void;
}) {
    const bytes =
        device.bytes_sent +
        device.bytes_received;

    const packets =
        device.packets_sent +
        device.packets_received;

    const share =
        (bytes /
            Math.max(totalTraffic, 1)) *
        100;

    const scope = getDeviceScope(
        device.ip_address
    );

    return (
        <button
            type="button"
            onClick={onSelect}
            className={`devices-row ${
                selected
                    ? "devices-row--selected"
                    : ""
            }`}
        >
            <div className="devices-row__device">
                <p>
                    {device.ip_address}
                </p>

                <span>
                    {scope} ·{" "}
                    {formatNumber(packets)}{" "}
                    packets ·{" "}
                    {formatBytes(bytes)}
                </span>
            </div>

            <span className="devices-row__scope">
                {scope}
            </span>

            <span className="devices-row__protocols">
                {formatProtocols(
                    device.protocols
                )}
            </span>

            <span className="devices-row__packets">
                {formatNumber(packets)}
            </span>

            <div className="devices-row__traffic">
                <span className="devices-row__bytes">
                    {formatBytes(bytes)}
                </span>

                <span className="devices-row__traffic-track">
                    <span
                        className={`devices-row__traffic-fill ${
                            selected ||
                            scope ===
                                "Internal"
                                ? "devices-row__traffic-fill--cyan"
                                : "devices-row__traffic-fill--purple"
                        }`}
                        style={{
                            width: `${Math.min(
                                100,
                                Math.max(
                                    share,
                                    2
                                )
                            )}%`,
                        }}
                    />
                </span>

                <span className="devices-row__share">
                    {share.toFixed(
                        share >= 10
                            ? 0
                            : 1
                    )}
                    %
                </span>
            </div>
        </button>
    );
}

function DeviceProfile({
    device,
    totalTraffic,
    allDevices,
    conversations,
}: {
    device: Device | undefined;
    totalTraffic: number;
    allDevices: Device[];
    conversations: Conversation[];
}) {
    if (!device) {
        return (
            <aside className="device-profile device-profile--empty">
                Select a device to inspect
                traffic direction, ports,
                protocols, and observed
                activity.
            </aside>
        );
    }

    const bytes =
        device.bytes_sent +
        device.bytes_received;

    const packets =
        device.packets_sent +
        device.packets_received;

    const share = (
        (bytes /
            Math.max(totalTraffic, 1)) *
        100
    ).toFixed(1);

    const ports = [
        ...device.ports,
    ].sort((a, b) => a - b);

    const visiblePorts =
        ports.slice(0, 4);

    const remainingPorts = Math.max(
        ports.length -
            visiblePorts.length,
        0
    );

    const scope = getDeviceScope(
        device.ip_address
    );

    const mostActiveDevice = [
        ...allDevices,
    ].sort(
        (a, b) =>
            b.packets_sent +
            b.packets_received -
            (a.packets_sent +
                a.packets_received)
    )[0];

    const isMostActive =
        mostActiveDevice?.ip_address ===
        device.ip_address;

    return (
        <aside className="device-profile">
            <p className="device-profile__kicker">
                SELECTED DEVICE
            </p>

            <h2 className="device-profile__address">
                {device.ip_address}
            </h2>

            <div className="device-profile__badges">
                <span className="device-profile__badge device-profile__badge--scope">
                    {scope}
                </span>

                {isMostActive && (
                    <span className="device-profile__badge device-profile__badge--active">
                        Most active
                    </span>
                )}
            </div>

            <div className="device-profile__divider" />

            <section className="device-profile__section">
                <h3>Traffic</h3>

                <div className="device-profile__metrics">
                    <ProfileLine
                        label="Packets"
                        value={formatNumber(
                            packets
                        )}
                    />

                    <ProfileLine
                        label="Bytes"
                        value={formatBytes(
                            bytes
                        )}
                    />

                    <ProfileLine
                        label="Sent / received"
                        value={`${formatNumber(
                            device.packets_sent
                        )} / ${formatNumber(
                            device.packets_received
                        )}`}
                    />

                    <ProfileLine
                        label="Endpoint activity share"
                        value={`${share}%`}
                    />

                    <ProfileLine
                        label="Observed window"
                        value={formatDuration(
                            Math.max(
                                device.last_seen -
                                    device.first_seen,
                                0
                            )
                        )}
                    />
                </div>
            </section>

            <div className="device-profile__divider" />

            <section className="device-profile__section">
                <h3>Protocols</h3>

                <div className="device-profile__protocols">
                    {device.protocols
                        .length > 0 ? (
                        device.protocols.map(
                            (proto) => (
                                <span
                                    key={
                                        proto
                                    }
                                    className={`device-profile__protocol device-profile__protocol--${getProtocolTone(
                                        proto
                                    )}`}
                                >
                                    {
                                        proto
                                    }
                                </span>
                            )
                        )
                    ) : (
                        <span className="device-profile__empty-value">
                            Unknown
                        </span>
                    )}
                </div>
            </section>

            <section className="device-profile__section device-profile__section--ports">
                <h3>Ports</h3>

                <p className="device-profile__ports">
                    {visiblePorts.length >
                    0
                        ? visiblePorts.join(
                              ", "
                          )
                        : "None observed"}
                </p>

                {remainingPorts > 0 && (
                    <p className="device-profile__more-ports">
                        +
                        {formatNumber(
                            remainingPorts
                        )}{" "}
                        more ports
                    </p>
                )}
            </section>

            <div className="device-profile__divider" />

            <section className="device-profile__section device-profile__investigation">
                <h3>Investigation</h3>

                <Link
                    to={`/connections?device=${encodeURIComponent(
                        device.ip_address
                    )}`}
                    className="device-profile__button device-profile__button--secondary"
                >
                    View{" "}
                    {formatNumber(
                        conversations.length
                    )}{" "}
                    connections
                </Link>

                <Link
                    to={`/timeline?device=${encodeURIComponent(
                        device.ip_address
                    )}`}
                    className="device-profile__button device-profile__button--primary"
                >
                    Open timeline
                </Link>
            </section>
        </aside>
    );
}

function ProfileLine({
    label,
    value,
}: {
    label: string;
    value: string;
}) {
    return (
        <div className="device-profile__metric">
            <span>{label}</span>
            <strong>{value}</strong>
        </div>
    );
}

function compareDevices(
    a: Device,
    b: Device,
    sortKey: SortKey
) {
    const trafficA =
        a.bytes_sent +
        a.bytes_received;

    const trafficB =
        b.bytes_sent +
        b.bytes_received;

    const packetsA =
        a.packets_sent +
        a.packets_received;

    const packetsB =
        b.packets_sent +
        b.packets_received;

    if (sortKey === "traffic") {
        return trafficB - trafficA;
    }

    if (sortKey === "packets") {
        return packetsB - packetsA;
    }

    if (sortKey === "sent") {
        return (
            b.packets_sent -
            a.packets_sent
        );
    }

    if (sortKey === "received") {
        return (
            b.packets_received -
            a.packets_received
        );
    }

    return a.ip_address.localeCompare(
        b.ip_address,
        undefined,
        {
            numeric: true,
        }
    );
}

function formatProtocols(
    protocols: string[]
) {
    if (protocols.length === 0) {
        return "Unknown";
    }

    return protocols.join(" · ");
}

function getProtocolTone(
    protocol: string
) {
    const normalized =
        protocol.toUpperCase();

    if (normalized === "DNS") {
        return "cyan";
    }

    if (
        normalized === "HTTPS" ||
        normalized === "TLS"
    ) {
        return "purple";
    }

    if (normalized === "ICMP") {
        return "green";
    }

    return "slate";
}

function getDeviceScope(ip: string) {
    if (
        /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[0-1])\.)/.test(
            ip
        )
    ) {
        return "Internal";
    }

    if (
        /^(127\.|169\.254\.)/.test(
            ip
        )
    ) {
        return "Local";
    }

    if (
        /^(224\.|239\.)/.test(ip)
    ) {
        return "Multicast";
    }

    return "External";
}