export interface Analysis {
    total_packets: number;
    protocol_distribution: Record<string, number>;
    top_source_ips: Record<string, number>;
    top_destination_ips: Record<string, number>;
}

export interface CaptureSummary {
    total_packets: number;
    total_frames: number;
    unsupported_frames: number;
    total_bytes: number;
    analyzed_bytes: number;
    capture_duration: number;
    packets_per_second: number;
    unique_endpoints: number;
    unique_devices: number;
    unique_ports: number;
    average_packet_size: number;
    largest_packet: number;
    smallest_packet: number;
}

export interface Device {
    ip_address: string;
    endpoint_kind: string;

    packets_sent: number;
    packets_received: number;
    packets_observed: number;

    bytes_sent: number;
    bytes_received: number;
    bytes_observed: number;

    protocols: string[];
    ports: number[];

    first_seen: number;
    last_seen: number;
}

export interface Conversation {
    source_ip: string;
    destination_ip: string;

    source_port: number | null;
    destination_port: number | null;

    protocol: string;

    packet_count: number;
    total_bytes: number;

    start_time: number;
    end_time: number;

    duration: number;

    forward_packet_count: number;
    reverse_packet_count: number;
    directionality:
        | "bidirectional"
        | "unidirectional"
        | "multicast"
        | "broadcast"
        | "broadcast-like";
}

export interface StoryEvent {
    order: number;
    title: string;
    description: string;
}

export interface TimelineEvent {
    timestamp: number;
    source_ip: string;
    destination_ip: string;
    protocol: string;
}


export interface ReconstructionSummary {
    engine_version: string;
    event_count: number;
    flow_event_count: number;
    higher_level_event_count: number;
    analyzed_packets: number;
    linked_packets: number;
    evidence_coverage_percent: number;
    higher_level_linked_packets: number;
    higher_level_evidence_coverage_percent: number;
    event_type_counts: Record<string, number>;
    unlinked_packet_numbers: number[];
}

export interface PacketEvidence {
    packet_numbers: number[];
    payload_packet_numbers: number[];
    packet_count: number;
    first_packet_number: number;
    last_packet_number: number;
}

export interface ReconstructedEvent {
    event_id: string;
    event_type: string;
    category:
        | "flow"
        | "transport"
        | "name-resolution"
        | "control"
        | "fragmentation"
        | "signaling"
        | "application";
    status: "observed" | "matched" | "unmatched" | "incomplete";
    confidence: "confirmed" | "inferred";
    classification_scope: "packet" | "flow" | "transaction";
    start_time: number;
    end_time: number;
    source_ip: string;
    destination_ip: string;
    source_port: number | null;
    destination_port: number | null;
    protocol: string;
    directionality: Conversation["directionality"];
    title: string;
    summary: string;
    evidence: PacketEvidence;
    attributes: Record<string, unknown>;
}

export interface PacketRecord {
    packet_number: number;
    timestamp: number;
    source_ip: string;
    destination_ip: string;
    protocol: string;
    network_layer: string;
    transport_protocol: string;
    payload_protocol: string | null;
    ip_protocol_number: number | null;
    source_port: number | null;
    destination_port: number | null;
    length: number;
    tcp_flags: number | null;
    tcp_sequence: number | null;
    tcp_acknowledgement: number | null;
    tcp_window: number | null;
    tcp_payload_bytes: number;
    icmp_type: number | null;
    icmp_code: number | null;
    icmp_identifier: number | null;
    icmp_sequence: number | null;
    dns_transaction_id: number | null;
    dns_is_response: boolean | null;
    dns_opcode: number | null;
    dns_response_code: number | null;
    dns_question_name: string | null;
    dns_question_type: number | null;
    dns_question_class: number | null;
    dns_answer_count: number | null;
    dns_authority_count: number | null;
    dns_additional_count: number | null;
    sip_is_response: boolean | null;
    sip_method: string | null;
    sip_status_code: number | null;
    sip_reason_phrase: string | null;
    sip_request_uri: string | null;
    sip_call_id: string | null;
    sip_cseq_number: number | null;
    sip_cseq_method: string | null;
    sip_from: string | null;
    sip_to: string | null;
    sip_content_type: string | null;
    sip_content_length: number | null;
    sip_user_agent: string | null;
    sip_server: string | null;
    sip_via_branch: string | null;
    sip_dtmf_signal: string | null;
    sip_dtmf_duration_ms: number | null;
    http_is_response: boolean | null;
    http_method: string | null;
    http_request_target: string | null;
    http_version: string | null;
    http_status_code: number | null;
    http_reason_phrase: string | null;
    http_host: string | null;
    http_content_type: string | null;
    http_content_length: number | null;
    http_transfer_encoding: string | null;
    http_connection: string | null;
    http_user_agent: string | null;
    http_server: string | null;
    http_header_bytes: number | null;
    http_body_bytes_in_packet: number;
    http_header_complete: boolean;
    arp_operation: number | null;
    fragment_id: number | null;
    fragment_offset: number;
    more_fragments: boolean;
    dont_fragment: boolean;
    ip_header_bytes: number | null;
    ip_total_length: number | null;
    ip_payload_bytes: number | null;
    captured_ip_payload_bytes: number | null;
    ip_payload_truncated: boolean;
    fragment_payload_sha256: string | null;
}

export interface ProcessingMetadata {
    is_partial: boolean;
    limit_reason: "frame_limit" | "time_limit" | null;
    frames_processed: number;
    analyzed_packets: number;
    supported_ipv4_packets: number;
    supported_ipv6_packets: number;
    supported_arp_packets: number;
    unsupported_frames: number;
    frame_breakdown: Record<string, number>;
    unsupported_by_link_type: Record<string, number>;
    total_wire_bytes: number;
    capture_start: number | null;
    capture_end: number | null;
    parse_ms: number;
    analysis_ms: number;
    processing_ms: number;
    upload_ms: number;
    total_ms: number;
    max_frames: number;
    max_seconds: number;
}

export interface UploadResponse {
    capture_id: string | null;

    filename: string;

    analysis: Analysis;

    capture_summary: CaptureSummary;

    reconstruction: ReconstructionSummary;

    events: ReconstructedEvent[];

    devices: Device[];

    conversations: Conversation[];

    story: StoryEvent[];

    timeline: TimelineEvent[];

    processing: ProcessingMetadata;
}
