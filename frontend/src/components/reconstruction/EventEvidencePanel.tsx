import { useEffect, useMemo, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { ArrowUp, FileSearch, X } from "lucide-react";

import { getPacketRecord } from "../../services/packetlens";
import type {
    PacketRecord,
    ReconstructedEvent,
} from "../../types/analysis";
import {
    formatBytes,
    formatCount,
    formatNumber,
    formatTimestamp,
} from "../../utils/format";
import {
    formatReconstructedEndpoint,
    formatReconstructedRoute,
    getDisplayAttributes,
    getEventCategoryLabel,
    getEventStatusLabel,
    getReconstructionTone,
} from "../../utils/reconstructionPresentation";

import "./Reconstruction.css";

const EVIDENCE_PACKET_PAGE_SIZE = 120;

export default function EventEvidencePanel({
    captureId,
    event,
    onClose,
}: {
    captureId: string | null;
    event: ReconstructedEvent;
    onClose?(): void;
}) {
    const [selectedPacketNumber, setSelectedPacketNumber] = useState<
        number | null
    >(null);
    const [visiblePacketCount, setVisiblePacketCount] = useState(
        EVIDENCE_PACKET_PAGE_SIZE
    );
    const panelRef = useRef<HTMLElement | null>(null);
    const packetRecordRef = useRef<HTMLElement | null>(null);

    const visiblePacketNumbers = event.evidence.packet_numbers.slice(
        0,
        visiblePacketCount
    );

    const remainingPacketCount = Math.max(
        event.evidence.packet_count - visiblePacketNumbers.length,
        0
    );
    const nextPacketCount = Math.min(
        EVIDENCE_PACKET_PAGE_SIZE,
        remainingPacketCount
    );

    const activePacketNumber =
        selectedPacketNumber !== null &&
        event.evidence.packet_numbers.includes(selectedPacketNumber)
            ? selectedPacketNumber
            : null;

    useEffect(() => {
        if (activePacketNumber === null) {
            return;
        }

        const frame = window.requestAnimationFrame(() => {
            packetRecordRef.current?.scrollIntoView({
                behavior: "smooth",
                block: "nearest",
            });
        });

        return () => window.cancelAnimationFrame(frame);
    }, [activePacketNumber]);

    const packetQuery = useQuery({
        queryKey: [
            "capture",
            captureId,
            "packet",
            activePacketNumber,
        ],
        queryFn: () => getPacketRecord(captureId!, activePacketNumber!),
        enabled: Boolean(captureId && activePacketNumber !== null),
        retry: false,
    });

    const payloadPackets = useMemo(
        () => new Set(event.evidence.payload_packet_numbers),
        [event.evidence.payload_packet_numbers]
    );
    const displayAttributes = getDisplayAttributes(event);
    const tone = getReconstructionTone(event);

    const scrollToEventSummary = () => {
        const panel = panelRef.current;
        const container = panel?.parentElement;

        if (!panel) {
            return;
        }

        if (
            container &&
            container.scrollHeight > container.clientHeight
        ) {
            container.scrollTo({
                top: 0,
                behavior: "smooth",
            });
            return;
        }

        panel.scrollIntoView({
            behavior: "smooth",
            block: "start",
        });
    };

    return (
        <aside
            ref={panelRef}
            className={`event-evidence event-evidence--${tone}`}
            aria-label={`Evidence for ${event.title}`}
        >
            <header className="event-evidence__header">
                <div>
                    <p className="event-evidence__kicker">
                        RECONSTRUCTED EVENT EVIDENCE
                    </p>
                    <h3>{event.title}</h3>
                </div>

                {onClose && (
                    <button
                        type="button"
                        onClick={onClose}
                        className="event-evidence__close"
                        aria-label="Close event evidence"
                    >
                        <X size={18} strokeWidth={1.8} />
                    </button>
                )}
            </header>

            <p className="event-evidence__summary">{event.summary}</p>

            <div className="event-evidence__badges">
                <span>{getEventCategoryLabel(event)}</span>
                <span>{getEventStatusLabel(event)}</span>
                <span>{event.confidence} evidence</span>
                <span>{event.classification_scope}-level</span>
            </div>

            <dl className="event-evidence__facts">
                <div>
                    <dt>Route</dt>
                    <dd>{formatReconstructedRoute(event)}</dd>
                </div>
                <div>
                    <dt>Protocol</dt>
                    <dd>{event.protocol}</dd>
                </div>
                <div>
                    <dt>Observed</dt>
                    <dd>
                        {formatTimestamp(event.start_time)}
                        {event.end_time !== event.start_time
                            ? ` – ${formatTimestamp(event.end_time)}`
                            : ""}
                    </dd>
                </div>
                <div>
                    <dt>Evidence</dt>
                    <dd>
                        {formatCount(event.evidence.packet_count, "packet")}
                        {payloadPackets.size > 0
                            ? ` · ${formatCount(
                                  payloadPackets.size,
                                  "payload packet"
                              )}`
                            : ""}
                    </dd>
                </div>
            </dl>

            {displayAttributes.length > 0 && (
                <section className="event-evidence__section">
                    <h4>Reconstructed details</h4>
                    <dl className="event-evidence__attributes">
                        {displayAttributes.map((attribute) => (
                            <div key={attribute.label}>
                                <dt>{attribute.label}</dt>
                                <dd>{attribute.value}</dd>
                            </div>
                        ))}
                    </dl>
                </section>
            )}

            <section className="event-evidence__section">
                <div className="event-evidence__section-heading">
                    <h4>Supporting packets</h4>
                    <span>
                        Payload-bearing packet references are marked.
                    </span>
                </div>

                <p className="event-evidence__packet-progress">
                    Showing {formatCount(visiblePacketNumbers.length, "packet")} of{" "}
                    {formatCount(event.evidence.packet_count, "packet")}.
                </p>

                <div className="event-evidence__packets">
                    {visiblePacketNumbers.map((packetNumber) => {
                        const payload = payloadPackets.has(packetNumber);

                        return (
                            <button
                                type="button"
                                key={packetNumber}
                                disabled={!captureId}
                                onClick={() =>
                                    setSelectedPacketNumber(packetNumber)
                                }
                                aria-pressed={
                                    activePacketNumber === packetNumber
                                }
                                className={`event-evidence__packet ${
                                    payload
                                        ? "event-evidence__packet--payload"
                                        : ""
                                } ${
                                    activePacketNumber === packetNumber
                                        ? "event-evidence__packet--selected"
                                        : ""
                                }`}
                                title={
                                    captureId
                                        ? `Inspect packet ${packetNumber}`
                                        : "Packet lookup requires a live uploaded capture"
                                }
                            >
                                #{packetNumber}
                                {payload ? " · payload" : ""}
                            </button>
                        );
                    })}
                </div>

                {visiblePacketNumbers.length < event.evidence.packet_count && (
                    <button
                        type="button"
                        className="event-evidence__load-more"
                        onClick={() =>
                            setVisiblePacketCount(
                                (current) =>
                                    current + EVIDENCE_PACKET_PAGE_SIZE
                            )
                        }
                    >
                        Load {formatCount(nextPacketCount, "more packet reference")} ·{" "}
                        {formatNumber(visiblePacketNumbers.length)} of{" "}
                        {formatNumber(event.evidence.packet_count)} shown
                    </button>
                )}

                {!captureId && (
                    <p className="event-evidence__notice">
                        Detailed packet lookup is available after uploading a
                        capture to the live API.
                    </p>
                )}
            </section>

            {activePacketNumber !== null && captureId && (
                <section
                    ref={packetRecordRef}
                    className="event-evidence__packet-record"
                    tabIndex={-1}
                >
                    <div className="event-evidence__packet-navigation">
                        <button
                            type="button"
                            onClick={scrollToEventSummary}
                        >
                            <ArrowUp size={15} strokeWidth={1.9} />
                            Back to event summary
                        </button>
                    </div>

                    <div className="event-evidence__section-heading">
                        <h4>Packet #{activePacketNumber}</h4>
                        <FileSearch size={17} strokeWidth={1.8} />
                    </div>

                    {packetQuery.isPending && (
                        <p>Loading packet record…</p>
                    )}

                    {packetQuery.isError && (
                        <p>
                            The parsed packet record could not be loaded. The
                            packet reference remains valid evidence for this
                            event.
                        </p>
                    )}

                    {packetQuery.data && (
                        <PacketRecordDetails packet={packetQuery.data} />
                    )}
                </section>
            )}
        </aside>
    );
}

function PacketRecordDetails({ packet }: { packet: PacketRecord }) {
    const facts = buildPacketFacts(packet);

    return (
        <dl className="event-evidence__packet-facts">
            {facts.map((fact) => (
                <div key={fact.label}>
                    <dt>{fact.label}</dt>
                    <dd>{fact.value}</dd>
                </div>
            ))}
        </dl>
    );
}

function buildPacketFacts(
    packet: PacketRecord
): Array<{ label: string; value: string }> {
    const facts: Array<{ label: string; value: string }> = [
        { label: "Time", value: formatTimestamp(packet.timestamp) },
        {
            label: "Route",
            value: `${formatReconstructedEndpoint(
                packet.source_ip,
                packet.source_port
            )} → ${formatReconstructedEndpoint(
                packet.destination_ip,
                packet.destination_port
            )}`,
        },
        { label: "Classification", value: packet.protocol },
        {
            label: "Layers",
            value: [
                packet.network_layer,
                packet.transport_protocol,
                packet.payload_protocol,
            ]
                .filter(Boolean)
                .join(" · "),
        },
        { label: "Captured size", value: formatBytes(packet.length) },
    ];

    if (packet.transport_protocol === "TCP") {
        facts.push(
            { label: "TCP flags", value: formatTcpFlags(packet.tcp_flags) },
            {
                label: "TCP sequence / ACK",
                value: `${packet.tcp_sequence ?? "n/a"} / ${
                    packet.tcp_acknowledgement ?? "n/a"
                }`,
            },
            {
                label: "TCP payload",
                value: formatBytes(packet.tcp_payload_bytes),
            }
        );
    }

    if (packet.dns_transaction_id !== null) {
        facts.push({
            label: "DNS",
            value: `${
                packet.dns_is_response ? "Response" : "Query"
            } · ID ${packet.dns_transaction_id} · ${
                packet.dns_question_name ?? "question unavailable"
            }`,
        });
    }

    if (packet.sip_method || packet.sip_status_code !== null) {
        facts.push({
            label: "SIP message",
            value: packet.sip_is_response
                ? `${packet.sip_status_code ?? ""} ${
                      packet.sip_reason_phrase ?? ""
                  }`.trim()
                : `${packet.sip_method ?? "Request"} ${
                      packet.sip_request_uri ?? ""
                  }`.trim(),
        });

        if (packet.sip_call_id) {
            facts.push({ label: "SIP Call-ID", value: packet.sip_call_id });
        }

        if (packet.sip_dtmf_signal) {
            facts.push({
                label: "DTMF",
                value: `${packet.sip_dtmf_signal} · ${
                    packet.sip_dtmf_duration_ms ?? "unknown"
                } ms`,
            });
        }
    }

    if (packet.http_method || packet.http_status_code !== null) {
        facts.push({
            label: "HTTP message",
            value: packet.http_is_response
                ? `${packet.http_status_code ?? ""} ${
                      packet.http_reason_phrase ?? ""
                  }`.trim()
                : `${packet.http_method ?? "Request"} ${
                      packet.http_request_target ?? ""
                  }`.trim(),
        });

        if (packet.http_content_type) {
            facts.push({
                label: "HTTP content type",
                value: packet.http_content_type,
            });
        }
    }

    if (packet.icmp_type !== null) {
        facts.push({
            label: "ICMP",
            value: `Type ${packet.icmp_type} · Code ${
                packet.icmp_code ?? 0
            } · ID ${packet.icmp_identifier ?? "n/a"} · Sequence ${
                packet.icmp_sequence ?? "n/a"
            }`,
        });
    }

    if (packet.fragment_id !== null) {
        facts.push({
            label: "IPv4 fragment",
            value: `ID ${packet.fragment_id} · offset ${
                packet.fragment_offset
            } bytes · more fragments ${packet.more_fragments ? "yes" : "no"}`,
        });
    }

    return facts;
}

function formatTcpFlags(flags: number | null): string {
    if (flags === null) {
        return "Not available";
    }

    const names: string[] = [];
    const mapping: Array<[number, string]> = [
        [0x01, "FIN"],
        [0x02, "SYN"],
        [0x04, "RST"],
        [0x08, "PSH"],
        [0x10, "ACK"],
        [0x20, "URG"],
        [0x40, "ECE"],
        [0x80, "CWR"],
    ];

    for (const [bit, name] of mapping) {
        if ((flags & bit) !== 0) {
            names.push(name);
        }
    }

    return names.length > 0 ? names.join(", ") : "None";
}
