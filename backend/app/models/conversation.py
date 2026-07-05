from pydantic import BaseModel

class Conversation(BaseModel):
    source_ip: str
    destination_ip: str

    source_port: int | None
    destination_port: int | None

    protocol: str

    packet_count: int
    total_bytes: int

    start_time: float
    end_time: float

    duration: float
