from pydantic import BaseModel

#timestamp, source_ip, dest_ip, protocol, len

class PacketInfo(BaseModel):
    packet_number: int

    timestamp: float

    source_ip: str
    destination_ip: str

    protocol: str

    source_port: int | None = None
    destination_port: int | None = None

    length: int 
