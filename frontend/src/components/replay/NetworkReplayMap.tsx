import { useMemo, type CSSProperties, type KeyboardEvent } from "react";

import type { Device, TimelineEvent } from "../../types/analysis";
import { formatNumber } from "../../utils/format";

export type ReplayFlowTarget = {
    sourceIp: string;
    destinationIp: string;
    protocol: string;
};

type ReplayNode = {
    id: string;
    label: string;
    endpointKind: string;
    x: number;
    y: number;
    isPrimary: boolean;
    activePackets: number;
    representedIps: string[];
};

type ReplayPulseStyle = CSSProperties & {
    "--replay-pulse-duration": string;
    "--replay-pulse-delay": string;
};

type ReplayEdge = {
    key: string;
    sourceNodeId: string;
    destinationNodeId: string;
    sourceIp: string;
    destinationIp: string;
    protocol: string;
    protocolKind: string;
    packetCount: number;
    activePacketCount: number;
};

const MAX_VISIBLE_ENDPOINTS = 11;
const MAX_VISIBLE_EDGES = 18;
const OTHER_NODE_ID = "__other_endpoints__";
const MAP_CENTER_X = 500;
const MAP_CENTER_Y = 278;

const RING_POSITIONS = [
    { x: 500, y: 72 },
    { x: 744, y: 104 },
    { x: 884, y: 226 },
    { x: 844, y: 410 },
    { x: 654, y: 474 },
    { x: 346, y: 474 },
    { x: 156, y: 410 },
    { x: 116, y: 226 },
    { x: 256, y: 104 },
    { x: 705, y: 278 },
    { x: 295, y: 278 },
] as const;

function getProtocolKind(protocol: string): string {
    const normalized = protocol.toLowerCase();

    if (normalized.includes("dns")) return "dns";
    if (normalized.includes("icmp")) return "icmp";
    if (normalized.includes("sip")) return "sip";
    if (normalized.includes("cmp")) return "cmp";
    if (normalized.includes("http")) return "http";
    if (normalized.includes("arp")) return "arp";
    if (normalized.includes("quic")) return "quic";
    if (normalized.includes("tls")) return "tls";
    if (normalized.includes("ssdp")) return "ssdp";

    return "other";
}

function getEndpointKindLabel(endpointKind: string): string {
    switch (endpointKind) {
        case "internal":
            return "Internal";
        case "multicast":
            return "Multicast";
        case "broadcast":
            return "Broadcast";
        case "loopback":
            return "Loopback";
        default:
            return "Public-range IP";
    }
}

function buildPath(source: ReplayNode, destination: ReplayNode): string {
    const dx = destination.x - source.x;
    const dy = destination.y - source.y;
    const distance = Math.max(Math.sqrt(dx * dx + dy * dy), 1);
    const normalX = -dy / distance;
    const normalY = dx / distance;
    const direction = source.id.localeCompare(destination.id) <= 0 ? 1 : -1;
    const bend = Math.min(distance * 0.09, 27) * direction;
    const controlX = (source.x + destination.x) / 2 + normalX * bend;
    const controlY = (source.y + destination.y) / 2 + normalY * bend;

    return `M ${source.x} ${source.y} Q ${controlX} ${controlY} ${destination.x} ${destination.y}`;
}

function handleKeyboardActivation(
    event: KeyboardEvent<SVGGElement>,
    activate: () => void
) {
    if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        activate();
    }
}

function MainHostIcon() {
    return (
        <g className="network-replay-map__host-icon" aria-hidden="true">
            <rect x="-13" y="-10" width="26" height="17" rx="3" />
            <path d="M -6 12 H 6 M 0 7 V 12" />
        </g>
    );
}

export default function NetworkReplayMap({
    devices,
    contextEvents,
    activeEvents,
    onOpenEndpoint,
    onOpenFlow,
}: {
    devices: Device[];
    contextEvents: TimelineEvent[];
    activeEvents: TimelineEvent[];
    onOpenEndpoint(ipAddress: string): void;
    onOpenFlow(target: ReplayFlowTarget): void;
}) {
    const { nodes, edges } = useMemo(
        () => buildReplayGraph(devices, contextEvents, activeEvents),
        [activeEvents, contextEvents, devices]
    );

    const nodesById = useMemo(
        () => new Map(nodes.map((node) => [node.id, node])),
        [nodes]
    );
    const activeEdgeCount = edges.filter(
        (edge) => edge.activePacketCount > 0
    ).length;

    return (
        <div className="network-replay-map">
            <svg
                viewBox="0 0 1000 550"
                role="img"
                aria-label="Animated map of communication observed near the current playback position"
            >
                <defs>
                    {[
                        "dns",
                        "icmp",
                        "sip",
                        "cmp",
                        "http",
                        "arp",
                        "quic",
                        "tls",
                        "ssdp",
                        "other",
                    ].map((kind) => (
                        <marker
                            key={kind}
                            id={`replay-arrow-${kind}`}
                            markerWidth="6"
                            markerHeight="6"
                            refX="5.3"
                            refY="3"
                            orient="auto"
                            markerUnits="userSpaceOnUse"
                        >
                            <path
                                d="M 0 0 L 6 3 L 0 6 z"
                                className={`network-replay-map__arrow network-replay-map__arrow--${kind}`}
                            />
                        </marker>
                    ))}

                    <radialGradient id="replay-map-background" cx="50%" cy="48%" r="64%">
                        <stop offset="0%" stopColor="rgba(34, 211, 238, 0.06)" />
                        <stop offset="52%" stopColor="rgba(124, 58, 237, 0.025)" />
                        <stop offset="100%" stopColor="rgba(5, 9, 16, 0)" />
                    </radialGradient>
                </defs>

                <rect
                    x="0"
                    y="0"
                    width="1000"
                    height="550"
                    rx="28"
                    fill="url(#replay-map-background)"
                />

                <g className="network-replay-map__grid" aria-hidden="true">
                    <circle cx={MAP_CENTER_X} cy={MAP_CENTER_Y} r="110" />
                    <circle cx={MAP_CENTER_X} cy={MAP_CENTER_Y} r="205" />
                    <ellipse cx={MAP_CENTER_X} cy={MAP_CENTER_Y} rx="410" ry="230" />
                </g>

                <g className="network-replay-map__edges">
                    {edges.map((edge) => {
                        const source = nodesById.get(edge.sourceNodeId);
                        const destination = nodesById.get(edge.destinationNodeId);

                        if (!source || !destination) {
                            return null;
                        }

                        const path = buildPath(source, destination);
                        const pulseDuration = Math.max(
                            0.78,
                            1.7 - Math.log2(edge.activePacketCount + 1) * 0.12
                        );
                        const pulseCount =
                            edge.activePacketCount >= 40
                                ? 3
                                : edge.activePacketCount >= 8
                                  ? 2
                                  : 1;
                        const pulseStyles: ReplayPulseStyle[] = Array.from(
                            { length: pulseCount },
                            (_, index) => ({
                                "--replay-pulse-duration": `${pulseDuration}s`,
                                "--replay-pulse-delay": `${-(pulseDuration / pulseCount) * index}s`,
                            })
                        );

                        const activate = () =>
                            onOpenFlow({
                                sourceIp: edge.sourceIp,
                                destinationIp: edge.destinationIp,
                                protocol: edge.protocol,
                            });

                        return (
                            <g
                                key={edge.key}
                                className={[
                                    "network-replay-map__edge",
                                    edge.activePacketCount > 0
                                        ? "network-replay-map__edge--active"
                                        : "",
                                ]
                                    .filter(Boolean)
                                    .join(" ")}
                                role="link"
                                tabIndex={0}
                                aria-label={`Open ${edge.protocol} flow from ${edge.sourceIp} to ${edge.destinationIp}`}
                                onClick={activate}
                                onKeyDown={(event) =>
                                    handleKeyboardActivation(event, activate)
                                }
                            >
                                <path
                                    d={path}
                                    className="network-replay-map__edge-hitbox"
                                />
                                <path
                                    d={path}
                                    pathLength="100"
                                    className="network-replay-map__edge-path"
                                />
                                {edge.activePacketCount > 0 && (
                                    <>
                                        <path
                                            d={path}
                                            pathLength="100"
                                            className={[
                                                "network-replay-map__edge-active-guide",
                                                `network-replay-map__edge-active-guide--${edge.protocolKind}`,
                                            ].join(" ")}
                                            markerEnd={`url(#replay-arrow-${edge.protocolKind})`}
                                        />
                                        {pulseStyles.map((pulseStyle, index) => (
                                            <path
                                                key={`${edge.key}-pulse-${index}`}
                                                d={path}
                                                pathLength="100"
                                                className={[
                                                    "network-replay-map__edge-pulse",
                                                    `network-replay-map__edge-pulse--${edge.protocolKind}`,
                                                ].join(" ")}
                                                style={pulseStyle}
                                                aria-hidden="true"
                                            />
                                        ))}
                                    </>
                                )}
                                <title>
                                    {edge.protocol} · {formatNumber(edge.activePacketCount)} active of {formatNumber(edge.packetCount)} observed packet{edge.packetCount === 1 ? "" : "s"}
                                </title>
                            </g>
                        );
                    })}
                </g>

                <g className="network-replay-map__nodes">
                    {nodes.map((node) => {
                        const clickable = node.id !== OTHER_NODE_ID;
                        const activate = () => {
                            if (clickable) {
                                onOpenEndpoint(node.id);
                            }
                        };

                        return (
                            <g
                                key={node.id}
                                transform={`translate(${node.x} ${node.y})`}
                                className={[
                                    "network-replay-map__node",
                                    node.isPrimary
                                        ? "network-replay-map__node--primary"
                                        : "",
                                    node.activePackets > 0
                                        ? "network-replay-map__node--active"
                                        : "",
                                    clickable
                                        ? "network-replay-map__node--clickable"
                                        : "",
                                ]
                                    .filter(Boolean)
                                    .join(" ")}
                                role={clickable ? "link" : undefined}
                                tabIndex={clickable ? 0 : undefined}
                                aria-label={
                                    clickable
                                        ? `Open endpoint ${node.label}`
                                        : node.label
                                }
                                onClick={activate}
                                onKeyDown={(event) => {
                                    if (clickable) {
                                        handleKeyboardActivation(event, activate);
                                    }
                                }}
                            >
                                <circle
                                    className="network-replay-map__node-halo"
                                    r={node.isPrimary ? 46 : 37}
                                />
                                <circle
                                    className="network-replay-map__node-core"
                                    r={node.isPrimary ? 33 : 27}
                                />
                                {node.isPrimary ? (
                                    <MainHostIcon />
                                ) : (
                                    <text
                                        className="network-replay-map__node-icon"
                                        textAnchor="middle"
                                        dominantBaseline="central"
                                    >
                                        {node.id === OTHER_NODE_ID ? "…" : "•"}
                                    </text>
                                )}
                                <text
                                    className="network-replay-map__node-label"
                                    textAnchor="middle"
                                    y={node.isPrimary ? 57 : 49}
                                >
                                    {node.label}
                                </text>
                                <text
                                    className="network-replay-map__node-kind"
                                    textAnchor="middle"
                                    y={node.isPrimary ? 75 : 67}
                                >
                                    {node.isPrimary
                                        ? "Main host · most active address"
                                        : node.endpointKind}
                                </text>
                                {node.activePackets > 0 && (
                                    <text
                                        className="network-replay-map__node-count"
                                        textAnchor="middle"
                                        y={node.isPrimary ? -51 : -42}
                                    >
                                        {formatNumber(node.activePackets)} active
                                    </text>
                                )}
                            </g>
                        );
                    })}
                </g>

                {edges.length === 0 && (
                    <g className="network-replay-map__empty" aria-hidden="true">
                        <rect x="337" y="246" width="326" height="65" rx="14" />
                        <text x="500" y="272" textAnchor="middle">
                            No communication path was reconstructed
                        </text>
                        <text x="500" y="294" textAnchor="middle">
                            This capture may not contain addressable packet traffic
                        </text>
                    </g>
                )}

                {edges.length > 0 && activeEdgeCount === 0 && (
                    <g className="network-replay-map__idle" aria-hidden="true">
                        <rect x="350" y="510" width="300" height="27" rx="13.5" />
                        <text x="500" y="528" textAnchor="middle">
                            No pulse in this window · dotted paths show observed communications
                        </text>
                    </g>
                )}
            </svg>
        </div>
    );
}

function buildReplayGraph(
    devices: Device[],
    contextEvents: TimelineEvent[],
    activeEvents: TimelineEvent[]
): { nodes: ReplayNode[]; edges: ReplayEdge[] } {
    const rankedDevices = devices
        .slice()
        .sort((left, right) => right.packets_observed - left.packets_observed);
    const primary = rankedDevices[0];
    const selectedIps: string[] = [];

    if (primary) {
        selectedIps.push(primary.ip_address);
    }

    for (const device of rankedDevices) {
        if (selectedIps.length >= 8) break;
        if (!selectedIps.includes(device.ip_address)) {
            selectedIps.push(device.ip_address);
        }
    }

    const activeIps = new Set(
        activeEvents.flatMap((event) => [event.source_ip, event.destination_ip])
    );

    for (const ipAddress of activeIps) {
        if (selectedIps.length >= MAX_VISIBLE_ENDPOINTS) break;
        if (!selectedIps.includes(ipAddress)) {
            selectedIps.push(ipAddress);
        }
    }

    const selectedSet = new Set(selectedIps);
    const contextIps = new Set(
        contextEvents.flatMap((event) => [event.source_ip, event.destination_ip])
    );
    const hasOther = rankedDevices.some(
        (device) => !selectedSet.has(device.ip_address)
    ) || [...contextIps].some((ipAddress) => !selectedSet.has(ipAddress));

    const deviceByIp = new Map(
        rankedDevices.map((device) => [device.ip_address, device])
    );
    const activePacketCounts = new Map<string, number>();

    for (const event of activeEvents) {
        activePacketCounts.set(
            event.source_ip,
            (activePacketCounts.get(event.source_ip) ?? 0) + 1
        );
        activePacketCounts.set(
            event.destination_ip,
            (activePacketCounts.get(event.destination_ip) ?? 0) + 1
        );
    }

    const nodes: ReplayNode[] = selectedIps.map((ipAddress, index) => {
        const device = deviceByIp.get(ipAddress);
        const position =
            index === 0
                ? { x: MAP_CENTER_X, y: MAP_CENTER_Y }
                : RING_POSITIONS[(index - 1) % RING_POSITIONS.length];

        return {
            id: ipAddress,
            label: ipAddress,
            endpointKind: getEndpointKindLabel(
                device?.endpoint_kind ?? "public-range"
            ),
            x: position.x,
            y: position.y,
            isPrimary: index === 0,
            activePackets: activePacketCounts.get(ipAddress) ?? 0,
            representedIps: [ipAddress],
        };
    });

    if (hasOther && nodes.length < RING_POSITIONS.length + 1) {
        const otherIps = [...contextIps].filter(
            (ipAddress) => !selectedSet.has(ipAddress)
        );
        const position = RING_POSITIONS[(nodes.length - 1) % RING_POSITIONS.length];
        const activePackets = otherIps.reduce(
            (total, ipAddress) => total + (activePacketCounts.get(ipAddress) ?? 0),
            0
        );

        nodes.push({
            id: OTHER_NODE_ID,
            label: `Other endpoints (${otherIps.length})`,
            endpointKind: "Grouped",
            x: position.x,
            y: position.y,
            isPrimary: false,
            activePackets,
            representedIps: otherIps,
        });
    }

    const nodeIds = new Set(nodes.map((node) => node.id));
    const mapIpToNode = (ipAddress: string): string | null => {
        if (nodeIds.has(ipAddress)) return ipAddress;
        if (nodeIds.has(OTHER_NODE_ID)) return OTHER_NODE_ID;
        return null;
    };

    const edgeMap = new Map<string, ReplayEdge>();

    for (const event of contextEvents) {
        const sourceNodeId = mapIpToNode(event.source_ip);
        const destinationNodeId = mapIpToNode(event.destination_ip);

        if (
            !sourceNodeId ||
            !destinationNodeId ||
            sourceNodeId === destinationNodeId
        ) {
            continue;
        }

        const protocol = event.protocol || "Unknown";
        const key = `${sourceNodeId}|${destinationNodeId}|${protocol}`;
        const existing = edgeMap.get(key);

        if (existing) {
            existing.packetCount += 1;
            continue;
        }

        edgeMap.set(key, {
            key,
            sourceNodeId,
            destinationNodeId,
            sourceIp: event.source_ip,
            destinationIp: event.destination_ip,
            protocol,
            protocolKind: getProtocolKind(protocol),
            packetCount: 1,
            activePacketCount: 0,
        });
    }

    for (const event of activeEvents) {
        const sourceNodeId = mapIpToNode(event.source_ip);
        const destinationNodeId = mapIpToNode(event.destination_ip);

        if (
            !sourceNodeId ||
            !destinationNodeId ||
            sourceNodeId === destinationNodeId
        ) {
            continue;
        }

        const protocol = event.protocol || "Unknown";
        const key = `${sourceNodeId}|${destinationNodeId}|${protocol}`;
        const existing = edgeMap.get(key);

        if (existing) {
            existing.activePacketCount += 1;
            continue;
        }

        edgeMap.set(key, {
            key,
            sourceNodeId,
            destinationNodeId,
            sourceIp: event.source_ip,
            destinationIp: event.destination_ip,
            protocol,
            protocolKind: getProtocolKind(protocol),
            packetCount: 1,
            activePacketCount: 1,
        });
    }

    const edges = [...edgeMap.values()]
        .sort(
            (left, right) =>
                Number(right.activePacketCount > 0) -
                    Number(left.activePacketCount > 0) ||
                right.activePacketCount - left.activePacketCount ||
                right.packetCount - left.packetCount
        )
        .slice(0, MAX_VISIBLE_EDGES);

    return { nodes, edges };
}
