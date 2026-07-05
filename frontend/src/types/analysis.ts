export interface Analysis {
    total_packets: number;
    protocol_distribution: Record<string, number>;
    top_source_ips: Record<string, number>;
    top_destination_ips: Record<string, number>;
}

export interface CaptureSummary {
    total_packets: number;
    capture_duration: number;
    packets_per_second: number;
    unique_devices: number;
    unique_ports: number;
    average_packet_size: number;
    largest_packet: number;
    smallest_packet: number;
}

export interface Device {
    ip_address: string;

    packets_sent: number;
    packets_received: number;

    bytes_sent: number;
    bytes_received: number;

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
    event: string;
    description: string;
}

export interface ProcessingMetadata {
    is_partial: boolean;
    limit_reason: "frame_limit" | "time_limit" | null;
    frames_processed: number;
    supported_ipv4_packets: number;
    unsupported_frames: number;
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
