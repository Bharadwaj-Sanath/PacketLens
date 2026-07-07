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
    tcp_sequence: int | None = None
    tcp_acknowledgement: int | None = None
    tcp_window: int | None = None
    tcp_payload_bytes: int = 0

    icmp_type: int | None = None
    icmp_code: int | None = None
    icmp_identifier: int | None = None
    icmp_sequence: int | None = None

    dns_transaction_id: int | None = None
    dns_is_response: bool | None = None
    dns_opcode: int | None = None
    dns_response_code: int | None = None
    dns_question_name: str | None = None
    dns_question_type: int | None = None
    dns_question_class: int | None = None
    dns_answer_count: int | None = None
    dns_authority_count: int | None = None
    dns_additional_count: int | None = None

    sip_is_response: bool | None = None
    sip_method: str | None = None
    sip_status_code: int | None = None
    sip_reason_phrase: str | None = None
    sip_request_uri: str | None = None
    sip_call_id: str | None = None
    sip_cseq_number: int | None = None
    sip_cseq_method: str | None = None
    sip_from: str | None = None
    sip_to: str | None = None
    sip_content_type: str | None = None
    sip_content_length: int | None = None
    sip_user_agent: str | None = None
    sip_server: str | None = None
    sip_via_branch: str | None = None
    sip_dtmf_signal: str | None = None
    sip_dtmf_duration_ms: int | None = None

    http_is_response: bool | None = None
    http_method: str | None = None
    http_request_target: str | None = None
    http_version: str | None = None
    http_status_code: int | None = None
    http_reason_phrase: str | None = None
    http_host: str | None = None
    http_content_type: str | None = None
    http_content_length: int | None = None
    http_transfer_encoding: str | None = None
    http_connection: str | None = None
    http_user_agent: str | None = None
    http_server: str | None = None
    http_header_bytes: int | None = None
    http_body_bytes_in_packet: int = 0
    http_header_complete: bool = False

    arp_operation: int | None = None

    fragment_id: int | None = None
    fragment_offset: int = 0
    more_fragments: bool = False
    dont_fragment: bool = False
    ip_header_bytes: int | None = None
    ip_total_length: int | None = None
    ip_payload_bytes: int | None = None
    captured_ip_payload_bytes: int | None = None
    ip_payload_truncated: bool = False
    fragment_payload_sha256: str | None = None
