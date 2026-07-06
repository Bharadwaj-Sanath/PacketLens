from __future__ import annotations

import re


_TCP_PORT_LABELS = {
    20: "FTP-DATA-associated",
    21: "FTP-associated",
    22: "SSH-associated",
    23: "TELNET-associated",
    25: "SMTP-associated",
    53: "DNS-associated",
    80: "HTTP-associated",
    110: "POP3-associated",
    143: "IMAP-associated",
    389: "LDAP-associated",
    443: "TLS/HTTPS-associated",
    445: "SMB-associated",
    465: "SMTPS-associated",
    587: "SMTP-associated",
    993: "IMAPS-associated",
    995: "POP3S-associated",
    1433: "MSSQL-associated",
    1521: "Oracle-associated",
    3306: "MySQL-associated",
    3389: "RDP-associated",
    5432: "PostgreSQL-associated",
    5900: "VNC-associated",
    6379: "Redis-associated",
    8080: "HTTP-associated",
    8443: "TLS/HTTPS-associated",
    5060: "SIP-associated",
    5061: "SIP/TLS-associated",
}

_UDP_PORT_LABELS = {
    53: "DNS-associated",
    67: "DHCP-associated",
    68: "DHCP-associated",
    69: "TFTP-associated",
    123: "NTP-associated",
    137: "NetBIOS-associated",
    138: "NetBIOS-associated",
    161: "SNMP-associated",
    1900: "SSDP-associated",
    443: "QUIC-associated",
    5353: "mDNS-associated",
    5060: "SIP-associated",
    5061: "SIP/TLS-associated",
}

_SIP_REQUEST_RE = re.compile(
    rb"^(INVITE|ACK|BYE|CANCEL|REGISTER|OPTIONS|INFO|PRACK|UPDATE|MESSAGE|SUBSCRIBE|NOTIFY|REFER|PUBLISH)\s+",
    re.IGNORECASE,
)
_HTTP_REQUEST_RE = re.compile(
    rb"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE)\s+\S+\s+HTTP/\d(?:\.\d)?",
    re.IGNORECASE,
)


def _looks_like_dns_message(payload: bytes, transport_protocol: str) -> bool:
    data = payload

    if transport_protocol == "TCP":
        if len(data) < 14:
            return False
        declared_length = int.from_bytes(data[:2], "big")
        if declared_length < 12 or len(data) - 2 < declared_length:
            return False
        data = data[2 : 2 + declared_length]

    if len(data) < 12:
        return False

    flags = int.from_bytes(data[2:4], "big")
    opcode = (flags >> 11) & 0x0F
    if opcode > 6:
        return False

    question_count = int.from_bytes(data[4:6], "big")
    answer_count = int.from_bytes(data[6:8], "big")
    authority_count = int.from_bytes(data[8:10], "big")
    additional_count = int.from_bytes(data[10:12], "big")

    if question_count + answer_count + authority_count + additional_count == 0:
        return False

    if question_count == 0:
        return True

    cursor = 12
    labels_seen = 0

    while True:
        if cursor >= len(data):
            return False

        label_length = data[cursor]

        if label_length == 0:
            cursor += 1
            break

        if label_length & 0xC0 == 0xC0:
            if cursor + 2 > len(data):
                return False
            cursor += 2
            break

        if label_length & 0xC0 or label_length > 63:
            return False

        cursor += 1 + label_length
        labels_seen += 1

        if cursor > len(data) or labels_seen > 127:
            return False

    return cursor + 4 <= len(data)


def detect_payload_protocol(
    payload: bytes,
    *,
    transport_protocol: str,
    source_port: int | None,
    destination_port: int | None,
) -> str | None:
    """Return a payload-confirmed protocol label when evidence is present."""
    if not payload:
        return None

    sample = payload[:4096]
    upper = sample.upper()

    if (
        source_port == 53 or destination_port == 53
    ) and _looks_like_dns_message(sample, transport_protocol):
        return "DNS"

    if transport_protocol == "UDP" and 1900 in {source_port, destination_port}:
        if (
            upper.startswith(b"M-SEARCH ")
            or upper.startswith(b"NOTIFY ")
            or upper.startswith(b"HTTP/1.1 200")
        ):
            return "SSDP"

    if upper.startswith(b"SIP/2.0 ") or _SIP_REQUEST_RE.match(sample):
        return "SIP"

    if b"CONTENT-TYPE: APPLICATION/PKIXCMP" in upper:
        return "CMP over HTTP"

    if upper.startswith(b"HTTP/") or _HTTP_REQUEST_RE.match(sample):
        return "HTTP"

    return None


def identify_protocol(
    source_port: int | None,
    destination_port: int | None,
    transport_protocol: str,
    payload: bytes = b"",
) -> tuple[str, str | None]:
    """Classify traffic using payload evidence first, then transport-aware ports.

    The returned tuple is ``(display_label, payload_confirmed_label)``. Port
    labels deliberately end in ``-associated`` because a port number alone does
    not prove the application protocol.
    """
    normalized_transport = transport_protocol.upper()
    payload_protocol = detect_payload_protocol(
        payload,
        transport_protocol=normalized_transport,
        source_port=source_port,
        destination_port=destination_port,
    )

    if payload_protocol is not None:
        return payload_protocol, payload_protocol

    port_labels = (
        _TCP_PORT_LABELS
        if normalized_transport == "TCP"
        else _UDP_PORT_LABELS
        if normalized_transport == "UDP"
        else {}
    )

    if destination_port in port_labels:
        return port_labels[destination_port], None

    if source_port in port_labels:
        return port_labels[source_port], None

    return normalized_transport, None
