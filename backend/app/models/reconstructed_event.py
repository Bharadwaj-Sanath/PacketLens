from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

from backend.app.models.conversation import ConversationDirection


EventCategory = Literal[
    "flow",
    "transport",
    "name-resolution",
    "control",
    "fragmentation",
    "signaling",
    "application",
]
EventStatus = Literal[
    "observed",
    "matched",
    "unmatched",
    "incomplete",
]
EventConfidence = Literal["confirmed", "inferred"]
ClassificationScope = Literal["packet", "flow", "transaction"]


class PacketEvidence(BaseModel):
    """Packet-number references supporting a reconstructed event.

    PacketLens deliberately stores references to parsed packet records rather
    than duplicating packet metadata inside every event. Payload evidence is a
    subset of the supporting packets and is kept separate from flow-level
    classification evidence.
    """

    packet_numbers: list[int] = Field(min_length=1)
    payload_packet_numbers: list[int] = Field(default_factory=list)
    packet_count: int = Field(gt=0)
    first_packet_number: int = Field(gt=0)
    last_packet_number: int = Field(gt=0)

    @model_validator(mode="after")
    def validate_packet_references(self) -> "PacketEvidence":
        normalized = sorted(set(self.packet_numbers))

        if normalized != self.packet_numbers:
            raise ValueError(
                "packet_numbers must be sorted and contain no duplicates."
            )

        if self.packet_count != len(normalized):
            raise ValueError(
                "packet_count must match the number of packet references."
            )

        if self.first_packet_number != normalized[0]:
            raise ValueError(
                "first_packet_number must match the first packet reference."
            )

        if self.last_packet_number != normalized[-1]:
            raise ValueError(
                "last_packet_number must match the last packet reference."
            )

        payload_numbers = sorted(set(self.payload_packet_numbers))
        if payload_numbers != self.payload_packet_numbers:
            raise ValueError(
                "payload_packet_numbers must be sorted and contain no duplicates."
            )

        if not set(payload_numbers).issubset(normalized):
            raise ValueError(
                "payload packet references must be included in packet_numbers."
            )

        return self


class ReconstructedEvent(BaseModel):
    """Evidence-backed event produced by a reconstruction engine."""

    event_id: str = Field(min_length=1)
    event_type: str = Field(min_length=1)
    category: EventCategory
    status: EventStatus
    confidence: EventConfidence
    classification_scope: ClassificationScope

    start_time: float
    end_time: float

    source_ip: str
    destination_ip: str
    source_port: int | None = None
    destination_port: int | None = None

    protocol: str
    directionality: ConversationDirection

    title: str
    summary: str
    evidence: PacketEvidence
    attributes: dict[str, Any] = Field(default_factory=dict)


class ReconstructionSummary(BaseModel):
    engine_version: str
    event_count: int = Field(ge=0)
    flow_event_count: int = Field(ge=0)
    higher_level_event_count: int = Field(ge=0)
    analyzed_packets: int = Field(ge=0)
    linked_packets: int = Field(ge=0)
    evidence_coverage_percent: float = Field(ge=0, le=100)
    higher_level_linked_packets: int = Field(ge=0)
    higher_level_evidence_coverage_percent: float = Field(ge=0, le=100)
    event_type_counts: dict[str, int] = Field(default_factory=dict)
    unlinked_packet_numbers: list[int] = Field(default_factory=list)


class ReconstructionResult(BaseModel):
    summary: ReconstructionSummary
    events: list[ReconstructedEvent]
