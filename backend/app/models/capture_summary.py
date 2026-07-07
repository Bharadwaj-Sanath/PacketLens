from pydantic import BaseModel


class CaptureSummary(BaseModel):
    # ``total_packets`` remains the analyzed packet count for API compatibility.
    total_packets: int
    total_frames: int
    unsupported_frames: int

    # Total bytes across every processed frame, including unsupported frames.
    total_bytes: int
    # Bytes represented by packets PacketLens decoded into endpoint activity.
    analyzed_bytes: int
    capture_duration: float
    packets_per_second: float

    unique_endpoints: int
    # Deprecated compatibility field; frontend wording now uses endpoints.
    unique_devices: int
    unique_ports: int

    average_packet_size: float
    largest_packet: int
    smallest_packet: int
