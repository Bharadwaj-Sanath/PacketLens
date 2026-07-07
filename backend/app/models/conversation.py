from typing import Literal

from pydantic import BaseModel


ConversationDirection = Literal[
    "bidirectional",
    "unidirectional",
    "multicast",
    "broadcast",
    "broadcast-like",
]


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

    # Direction is measured relative to the first observed packet in the flow.
    forward_packet_count: int = 0
    reverse_packet_count: int = 0
    directionality: ConversationDirection = "unidirectional"
