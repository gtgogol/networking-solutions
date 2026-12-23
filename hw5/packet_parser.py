import struct
import ipaddress


TCP_FLAGS = {
    0b00000001: "F",  # завершение соединения
    0b00000010: "S",  # установка соединения
    0b00000100: "R",  # сброс соединения
    0b00001000: "P",  # проталкивание данных приложению
    0b00010000: ".",  # подтверждение получения (ACK в нотации tcpdump)
    0b00100000: "U",  # срочные данные
    0b01000000: "E",  # ECN-Echo
    0b10000000: "C",  # Congestion Window Reduced
}


def format_mac(raw: bytes) -> str:
    return ":".join(f"{byte:02x}" for byte in raw)


def format_ipv4_flags(bits: int) -> str:
    flags = []
    if bits & 0b100:
        flags.append("R")
    if bits & 0b010:
        flags.append("DF")
    if bits & 0b001:
        flags.append("MF")
    return "+".join(flags) if flags else "-"


def parse_packet(packet_bytes: bytes) -> dict:
    packet = {}

    # Ethernet: минимальный заголовок 14 байт
    packet["dst_mac"] = format_mac(packet_bytes[0:6]) if len(packet_bytes) >= 6 else "?"
    packet["src_mac"] = format_mac(packet_bytes[6:12]) if len(packet_bytes) >= 12 else "?"
    if len(packet_bytes) < 14:
        packet["ether_type"] = None
        return packet

    packet["ether_type"] = struct.unpack("!H", packet_bytes[12:14])[0]

    if packet["ether_type"] == 0x0800:
        packet |= parse_ipv4(packet_bytes)
    elif packet["ether_type"] == 0x86DD:
        packet |= parse_ipv6(packet_bytes)
    else:
        return packet

    proto = packet.get("proto")
    if proto not in (6, 17):
        return packet

    if packet.get("ip_type") == 4:
        # Не разбираем транспортный заголовок у не-первых фрагментов IPv4
        if packet.get("ip_frag", 0) != 0:
            return packet
        ihl = packet.get("ip_header_length", 0)
        if ihl < 20:
            return packet
        offset = 14 + ihl
    else:
        offset = 14 + 40

    if proto == 6:
        packet |= parse_tcp(packet_bytes, offset)
    else:
        packet |= parse_udp(packet_bytes, offset)

    return packet


def parse_ipv4(packet_bytes: bytes) -> dict:
    offset = 14
    if len(packet_bytes) < offset + 20:
        return {}

    version_ihl, _, length, ip_id, flags_offset,ttl, proto, checksum,\
        src_ip, dst_ip = struct.unpack("!BBHHHBBH4s4s", packet_bytes[offset:offset + 20])

    packet = {}
    packet["ip_type"] = 4
    packet["ip_header_length"] = (version_ihl & 0b00001111) * 4
    packet["ip_length"] = length
    packet["ip_id"] = ip_id
    packet["ttl"] = ttl
    packet["proto"] = proto
    packet["ip_checksum"] = checksum
    packet["src_ip"] = ipaddress.IPv4Address(src_ip)
    packet["dst_ip"] = ipaddress.IPv4Address(dst_ip)
    packet["ip_flags"] = format_ipv4_flags((flags_offset >> 13) & 0b111)
    packet["ip_frag"] = (flags_offset & 0x1FFF) * 8
    return packet


def parse_ipv6(packet_bytes: bytes) -> dict:
    offset = 14
    if len(packet_bytes) < offset + 40:
        return {}

    (version_traffic_flow_label, payload_length, proto, hop_limit,
     src_ip, dst_ip) = struct.unpack(
        "!IHBB16s16s", packet_bytes[offset:offset + 40]
    )

    packet = {}
    packet["ip_type"] = 6
    packet["flow_label"] = version_traffic_flow_label & 0x000FFFFF
    packet["ip_length"] = payload_length
    packet["proto"] = proto
    packet["ttl"] = hop_limit
    packet["src_ip"] = ipaddress.IPv6Address(src_ip)
    packet["dst_ip"] = ipaddress.IPv6Address(dst_ip)
    return packet


def parse_tcp(packet_bytes: bytes, offset: int) -> dict:
    if len(packet_bytes) < offset + 20:
        return {}

    (src_port, dst_port, seq, ack, offset_flags, flags,
     window_size, checksum, _urgent) = struct.unpack(
        "!HHIIBBHHH", packet_bytes[offset:offset + 20]
    )

    packet = {}
    packet["src_port"] = src_port
    packet["dst_port"] = dst_port
    packet["seq"] = seq
    packet["ack"] = ack
    packet["tcp_header_length"] = ((offset_flags >> 4) & 0xF) * 4
    packet["tcp_flags"] = "".join(symbol for bit, symbol in TCP_FLAGS.items() if flags & bit)
    packet["window_size"] = window_size
    packet["proto_checksum"] = checksum
    return packet


def parse_udp(packet_bytes: bytes, offset: int) -> dict:
    if len(packet_bytes) < offset + 8:
        return {}

    src_port, dst_port, length, checksum = struct.unpack(
        "!HHHH", packet_bytes[offset:offset + 8]
    )

    packet = {}
    packet["src_port"] = src_port
    packet["dst_port"] = dst_port
    packet["length"] = length
    packet["proto_checksum"] = checksum
    return packet
