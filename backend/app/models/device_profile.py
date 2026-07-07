from pydantic import BaseModel


class DeviceProfile(BaseModel):
    ip_address: str
    endpoint_kind: str

    packets_sent: int
    packets_received: int
    packets_observed: int

    bytes_sent: int
    bytes_received: int
    bytes_observed: int

    protocols: list[str]
    ports: list[int]

    first_seen: float
    last_seen: float
