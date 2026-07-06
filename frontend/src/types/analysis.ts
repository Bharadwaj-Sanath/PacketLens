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

    devices: Device[];

    conversations: Conversation[];

    story: StoryEvent[];

    timeline: TimelineEvent[];

    processing: ProcessingMetadata;
}
