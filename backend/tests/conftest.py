from scapy.config import conf

# Tests use Scapy only to generate IPv4/Ethernet fixtures. PacketLens parses
# IPv6 headers directly, so Scapy's host route discovery is unnecessary here.
conf.ipv6_enabled = False
