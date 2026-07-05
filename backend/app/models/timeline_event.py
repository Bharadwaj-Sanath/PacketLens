from pydantic import BaseModel


class TimelineEvent(BaseModel):
    timestamp: float

    source_ip: str
    destination_ip: str

    protocol: str

    event: str

    description: str
