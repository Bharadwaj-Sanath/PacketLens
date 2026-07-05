from pydantic import BaseModel


class DeviceProfile(BaseModel):
    ip_address: str

    packets_sent: int
    packets_received: int

    bytes_sent: int
    bytes_received: int

    protocols: list[str]
    ports: list[int]

    first_seen: float
    last_seen: float
