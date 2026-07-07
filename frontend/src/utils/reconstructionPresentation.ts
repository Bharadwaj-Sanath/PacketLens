import type { ReconstructedEvent } from "../types/analysis";
import { formatBytes, formatDuration } from "./format";

export type ReconstructionTone =
    | "cyan"
    | "purple"
    | "green"
    | "amber"
    | "red"
    | "slate";

const ATTRIBUTE_PRIORITY = [
    "signal",
    "duration_ms",
    "call_id",
    "setup_status",
    "termination_status",
    "method",
    "request_target",
    "request_uri",
    "final_status_code",
    "final_reason_phrase",
    "response_time_ms",
    "query_name",
    "query_type_name",
    "response_code_name",
    "answer_count",
    "fragment_id",
    "fragment_count",
    "reassembly_status",
    "expected_payload_bytes",
    "covered_payload_bytes",
    "handshake_status",
    "session_state",
    "captured_tcp_payload_bytes",
    "flow_classification",
];

const HIDDEN_ATTRIBUTE_KEYS = new Set([
    "request_packet_numbers",
    "response_packet_numbers",
    "handshake_packet_numbers",
    "termination_packet_numbers",
    "fin_packet_numbers",
    "ack_packet_numbers",
    "reset_packet_numbers",
    "fragments",
]);

export function isMeaningfulReconstructedEvent(
    event: ReconstructedEvent
): boolean {
    return event.event_type !== "flow_observed";
}

export function getReconstructedEventPriority(
    event: ReconstructedEvent
): number {
    const priorities: Record<string, number> = {
        sip_dtmf_relay: 120,
        cmp_http_transaction_matched: 115,
        http_transaction_matched: 110,
        sip_call_observed: 105,
        ipv4_fragment_overlap_observed: 100,
        ipv4_fragment_set_incomplete: 98,
        ipv4_fragment_set_reconstructed: 95,
        dns_transaction_matched: 90,
        icmp_echo_matched: 90,
        tcp_connection_reset: 88,
        sip_request_unanswered: 86,
        dns_query_unanswered: 86,
        icmp_echo_request_unanswered: 86,
        http_request_unanswered: 86,
        tcp_connection_established: 80,
        tcp_connection_closed: 80,
        tcp_connection_closure_observed: 76,
        sip_transaction_matched: 74,
        tcp_session_observed: 60,
        sip_ack_observed: 45,
        sip_message_observed: 40,
    };

    return priorities[event.event_type] ?? 50;
}


export function selectHighlightedEvents(
    events: ReconstructedEvent[],
    limit: number
): ReconstructedEvent[] {
    const ordered = [...events].sort(
        (left, right) =>
            getReconstructedEventPriority(right) -
                getReconstructedEventPriority(left) ||
            left.start_time - right.start_time ||
            left.evidence.first_packet_number -
                right.evidence.first_packet_number
    );
    const selected: ReconstructedEvent[] = [];
    const selectedTypes = new Set<string>();

    for (const event of ordered) {
        if (selectedTypes.has(event.event_type)) {
            continue;
        }

        selected.push(event);
        selectedTypes.add(event.event_type);

        if (selected.length === limit) {
            return selected;
        }
    }

    for (const event of ordered) {
        if (
            selected.some(
                (selectedEvent) => selectedEvent.event_id === event.event_id
            )
        ) {
            continue;
        }

        selected.push(event);
        if (selected.length === limit) {
            break;
        }
    }

    return selected;
}

export function getReconstructionTone(
    event: ReconstructedEvent
): ReconstructionTone {
    if (event.status === "incomplete" || event.status === "unmatched") {
        return event.category === "transport" ? "amber" : "red";
    }

    if (event.event_type === "sip_dtmf_relay") {
        return "purple";
    }

    if (event.category === "application" || event.category === "signaling") {
        return "purple";
    }

    if (event.category === "name-resolution") {
        return "cyan";
    }

    if (event.category === "control" || event.category === "fragmentation") {
        return "green";
    }

    if (event.category === "transport") {
        return "cyan";
    }

    return "slate";
}

export function getEventCategoryLabel(
    event: ReconstructedEvent
): string {
    const labels: Record<ReconstructedEvent["category"], string> = {
        flow: "Flow",
        transport: "Transport",
        "name-resolution": "Name resolution",
        control: "Control",
        fragmentation: "Fragmentation",
        signaling: "Signaling",
        application: "Application",
    };

    return labels[event.category];
}

export function getEventStatusLabel(
    event: ReconstructedEvent
): string {
    const labels: Record<ReconstructedEvent["status"], string> = {
        observed: "Observed",
        matched: "Matched",
        unmatched: "Unmatched",
        incomplete: "Incomplete",
    };

    return labels[event.status];
}

export function formatReconstructedEndpoint(
    ip: string,
    port: number | null
): string {
    if (port === null) {
        return ip;
    }

    return ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`;
}

export function formatReconstructedRoute(
    event: ReconstructedEvent
): string {
    const source = formatReconstructedEndpoint(
        event.source_ip,
        event.source_port
    );
    const destination = formatReconstructedEndpoint(
        event.destination_ip,
        event.destination_port
    );
    const arrow = event.directionality === "bidirectional" ? "↔" : "→";

    return `${source} ${arrow} ${destination}`;
}

export function getDisplayAttributes(
    event: ReconstructedEvent,
    limit = 8
): Array<{ label: string; value: string }> {
    const entries = Object.entries(event.attributes)
        .filter(([key, value]) => {
            if (HIDDEN_ATTRIBUTE_KEYS.has(key) || value === null) {
                return false;
            }

            if (Array.isArray(value) && value.length === 0) {
                return false;
            }

            if (
                typeof value === "object" &&
                !Array.isArray(value) &&
                Object.keys(value as Record<string, unknown>).length === 0
            ) {
                return false;
            }

            return true;
        })
        .sort(([left], [right]) => {
            const leftIndex = ATTRIBUTE_PRIORITY.indexOf(left);
            const rightIndex = ATTRIBUTE_PRIORITY.indexOf(right);

            if (leftIndex === -1 && rightIndex === -1) {
                return left.localeCompare(right);
            }

            if (leftIndex === -1) {
                return 1;
            }

            if (rightIndex === -1) {
                return -1;
            }

            return leftIndex - rightIndex;
        });

    return entries
        .map(([key, value]) => ({
            label: formatAttributeLabel(key),
            value: formatAttributeValue(value, key),
        }))
        .filter((entry) => entry.value.length > 0)
        .slice(0, limit);
}

function formatAttributeLabel(key: string): string {
    const labels: Record<string, string> = {
        call_id: "Call-ID",
        cseq_method: "CSeq method",
        cseq_number: "CSeq number",
        duration_ms: "Duration",
        response_time_ms: "Response time",
        request_uri: "Request URI",
        syn_packet_number: "SYN packet number",
        syn_ack_packet_number: "SYN-ACK packet number",
        final_ack_packet_number: "Final ACK packet number",
        captured_tcp_payload_bytes: "Captured TCP payload",
        captured_tcp_payload_packet_count: "TCP payload packets",
    };

    return (
        labels[key] ??
        key
            .split("_")
            .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
            .join(" ")
    );
}

function formatAttributeValue(value: unknown, key?: string): string {
    if (typeof value === "boolean") {
        return value ? "Yes" : "No";
    }

    if (typeof value === "number") {
        if (key === "handshake_duration") {
            return formatDuration(value);
        }

        if (key?.endsWith("_ms")) {
            return `${value.toLocaleString(undefined, {
                maximumFractionDigits: 3,
            })} ms`;
        }

        if (key === "captured_tcp_payload_bytes") {
            return formatBytes(value);
        }

        return Number.isInteger(value)
            ? value.toLocaleString()
            : value.toLocaleString(undefined, {
                  maximumFractionDigits: 3,
              });
    }

    if (typeof value === "string") {
        if (
            key &&
            [
                "setup_status",
                "termination_status",
                "handshake_status",
                "session_state",
                "reassembly_status",
            ].includes(key)
        ) {
            return humanizeEnum(value);
        }

        return value;
    }

    if (Array.isArray(value)) {
        return value
            .map((item) => formatAttributeValue(item))
            .filter(Boolean)
            .join(", ");
    }

    if (value && typeof value === "object") {
        const compact = Object.entries(value as Record<string, unknown>)
            .slice(0, 6)
            .map(
                ([itemKey, item]) =>
                    `${humanizeEnum(itemKey)}: ${formatAttributeValue(item)}`
            )
            .join(" · ");

        return compact;
    }

    return "";
}

function humanizeEnum(value: string): string {
    const labels: Record<string, string> = {
        fin_complete: "FIN close complete",
        fin_observed: "FIN close partially observed",
        established_closed: "Established and closed",
        established_reset: "Established, then reset",
        established_closure_incomplete: "Established; close incomplete",
        established_no_termination_observed: "Established; termination not observed",
        reset_observed: "Reset observed",
        closure_observed: "Closure observed",
        partial_closure_observed: "Partial closure observed",
        partial_handshake: "Partial handshake",
        midstream_payload_observed: "Midstream payload observed",
        midstream_control_observed: "Midstream control traffic observed",
        not_observed: "Not observed",
        ambiguous_overlap: "Ambiguous overlap",
        incomplete_missing_initial_fragment: "Incomplete: initial fragment missing",
        incomplete_missing_terminal_fragment: "Incomplete: terminal fragment missing",
        incomplete_gap: "Incomplete: fragment gap",
        incomplete_truncated_capture: "Incomplete: capture truncated",
        invalid_nonfinal_length: "Invalid non-final fragment length",
        complete_with_duplicates: "Complete with duplicate fragments",
    };

    return (
        labels[value] ??
        value
            .split("_")
            .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
            .join(" ")
    );
}
