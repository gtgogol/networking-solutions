import struct, ipaddress

IPV4_FLAGS = {
    0b000: "",
    0b001: "MF", # не последний фрагмент
    0b010: "DF", # нельзя фрагментировать
    0b100: "CorruptedPackage" # повреждён или битый паект
}


def parse_packet(packet_bytes: bytes, write_file: str) -> dict:
    packet = {}
    packet["dst_mac"] = struct.unpack("!3H", packet_bytes[0:6])
    packet["src_mac"] = struct.unpack("!3H", packet_bytes[6:12])
    packet["ether_type"] = struct.unpack("!H", packet_bytes[12:14])
    if packet["ether_type"] in (0x86DD, 0x0800):
        packet |= parse_ipv4(packet_bytes) if packet["ether_type"] == 0x0800 else parse_ipv6
        if packet["proto"] in (6, 17):
            #14 байт заголовка езернета + 20 байт заголовка айпи в4 или + 40 байт в айпи в6
            offset = 14 + packet["ip_header_length"] if packet["ether_type"] == 0x0800 else 54
            packet |= parse_utp(packet_bytes, offset) if packet["proto"] == 6 else parse_udp(packet_bytes, offset)
    return packet
        


def parse_ipv4(packet_bytes: bytes) -> dict:
    packet = {}
    offset = 14
    version_ihl, _, length, _, flags_offset, ttl, proto, checksum, src_ip, dst_ip = struct.unpack('!BBHHHBBH4s4s', packet_bytes[offset: offset + 20])
    packet["ip_type"] = 4
    packet["ip_header_length"] = (version_ihl & 0b00001111) * 4
    packet["ip_length"] = length
    packet["ttl"] = ttl
    packet["proto"] = proto
    packet["checksum"] = checksum
    packet["src_ip"] = ipaddress.IPv4Address(src_ip)
    packet["dst_ip"] = ipaddress.IPv4Address(dst_ip)
    packet["flags"] = IPV4_FLAGS[(flags_offset >> 13) & 0b111]
    return packet

def parse_ipv6(packet_bytes: bytes) -> dict:
    packet = {}
    offset = 14
    _, payload_length, proto, ttl, src_ip, dst_ip = struct.unpack("!IHBB16s16s", packet_bytes[offset: offset + 40])
    packet["ip_type"] = 6
    packet["ip_length"] = payload_length + 40
    packet["proto"] = proto
    packet["ttl"] = ttl
    packet["src_ip"] = ipaddress.IPv6Address(src_ip)
    packet["dst_ip"] = ipaddress.IPv6Address(dst_ip)
    return packet

def parse_utp(packet_bytes: bytes, offset: int) -> dict:
    pass

def parse_udp(packet_bytes: bytes, offset: int) -> dict:
    pass