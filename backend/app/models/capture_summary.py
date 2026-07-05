from pydantic import BaseModel


class CaptureSummary(BaseModel):
    total_packets: int
    total_bytes: int
    capture_duration: float
    packets_per_second: float

    unique_devices: int
    unique_ports: int

    average_packet_size: float
    largest_packet: int
    smallest_packet: int
