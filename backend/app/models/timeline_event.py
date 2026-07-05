from pydantic import BaseModel


class TimelineEvent(BaseModel):
    """Compact packet timeline record.

    Human-readable labels and descriptions are deterministic presentation
    details derived from these fields by the frontend. Keeping them out of
    every row avoids repeating large strings for captures with many packets.
    """

    timestamp: float

    source_ip: str
    destination_ip: str

    protocol: str
