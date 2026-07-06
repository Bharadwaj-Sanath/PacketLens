from pydantic import BaseModel


class PacketInfo(BaseModel):
    packet_number: int
    timestamp: float

    source_ip: str
    destination_ip: str

    protocol: str
    network_layer: str = "IPv4"
    transport_protocol: str = "IP"
    payload_protocol: str | None = None
    ip_protocol_number: int | None = None

    source_port: int | None = None
    destination_port: int | None = None

    length: int

    tcp_flags: int | None = None
    icmp_type: int | None = None
    icmp_code: int | None = None
    arp_operation: int | None = None

    fragment_id: int | None = None
    fragment_offset: int = 0
    more_fragments: bool = False
