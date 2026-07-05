COMMON_PORTS = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    69: "TFTP",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-ALT",
    8443: "HTTPS-ALT",
}


def identify_protocol(
    source_port: int | None,
    destination_port: int | None,
    transport_protocol: str,
) -> str:
    """Infer an application label from common ports.

    This is a port-based classification only; it does not inspect payloads or
    prove that the named application protocol is actually in use.
    """

    if destination_port in COMMON_PORTS:
        return COMMON_PORTS[destination_port]

    if source_port in COMMON_PORTS:
        return COMMON_PORTS[source_port]

    return transport_protocol
