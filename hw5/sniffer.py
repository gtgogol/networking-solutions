import argparse
import datetime
import ipaddress
import select
import socket
import struct
import sys
import time
from pathlib import Path

from packet_parser import parse_packet
from pcap_writer import write_pcap
from expression_parser import parse_expression, match_expression


def sniff(ifaces: list[str], write_file: Path, n: int, is_verbose: bool, is_need_hex_dump: bool, protos: list[str],
          hostes: list[ipaddress.IPv4Address | ipaddress.IPv6Address], portes: list[int], expression_ast) -> None:
    if not hasattr(socket, "AF_PACKET"):
        sys.exit("Не удалось захватить пакеты")

    sockets = {}
    try:
        for iface in ifaces:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
            sock.bind((iface, 0))
            sock.setblocking(False)
            sockets[sock] = iface

        while n is None or n > 0:
            readable, _, _ = select.select(list(sockets), [], [], 0.5)
            for sock in readable:
                if n is not None and n <= 0:
                    break

                try:
                    packet_bytes = sock.recv(65535)
                except BlockingIOError:
                    continue

                t = time.time()
                time_sec = int(t)
                time_usec = int(round((t - time_sec) * 1_000_000))
                packet = parse_packet(packet_bytes)

                if not packet_matches_filters(packet, protos, hostes, portes, expression_ast):
                    continue

                dt = datetime.datetime.fromtimestamp(time_sec)
                time_str = f"{dt:%H:%M:%S}.{time_usec:06d}"

                print_packet(packet, sockets[sock], len(packet_bytes), time_str)
                if is_verbose:
                    print_verbose(packet)
                if is_need_hex_dump:
                    print_hex(packet_bytes)
                if write_file is not None:
                    write_pcap(write_file, time_sec, time_usec, packet_bytes)

                if n is not None:
                    n -= 1
    except KeyboardInterrupt:
        print("Остановка сниффера...", file=sys.stderr)
    finally:
        for sock in sockets:
            sock.close()


def packet_matches_filters(packet: dict, protos: list[str], hostes: list, portes: list[int], expression_ast) -> bool:
    if protos is not None:
        proto_names = {6: "tcp", 17: "udp"}
        if proto_names.get(packet.get("proto")) not in protos:
            return False

    if hostes is not None:
        if packet.get("src_ip") not in hostes and packet.get("dst_ip") not in hostes:
            return False

    if portes is not None:
        if packet.get("src_port") not in portes and packet.get("dst_port") not in portes:
            return False

    if expression_ast is not None:
        if not match_expression(expression_ast, packet):
            return False

    return True


def format_endpoint(ip, port: int, ip_type: int) -> str:
    if ip_type == 6:
        return f"[{ip}]:{port}"
    return f"{ip}:{port}"


def print_packet(packet: dict, iface: str, length: int, time_str: str) -> None:
    result = [time_str, iface]
    proto_num = packet.get("proto")

    if proto_num == 6 and "src_port" in packet:
        result.append("TCP")
        src = format_endpoint(packet["src_ip"], packet["src_port"],
                              packet["ip_type"])
        dst = format_endpoint(packet["dst_ip"], packet["dst_port"],
                              packet["ip_type"])
        result.append(f"{src} > {dst}")
    elif proto_num == 17 and "src_port" in packet:
        result.append("UDP")
        src = format_endpoint(packet["src_ip"], packet["src_port"],
                              packet["ip_type"])
        dst = format_endpoint(packet["dst_ip"], packet["dst_port"],
                              packet["ip_type"])
        result.append(f"{src} > {dst}")
    elif packet.get("ip_type") == 4:
        result.append(f"IPv4(proto={proto_num})")
        result.append(f"{packet['src_ip']} > {packet['dst_ip']}")
    elif packet.get("ip_type") == 6:
        result.append(f"IPv6(nh={proto_num})")
        result.append(f"{packet['src_ip']} > {packet['dst_ip']}")
    else:
        ether_type = packet.get("ether_type")
        if ether_type is None:
            result.append("ETH(type=?)")
        else:
            result.append(f"ETH(type=0x{ether_type:04x})")
        result.append(f"{packet.get('src_mac', '?')} > {packet.get('dst_mac', '?')}")

    result.append(str(length))
    if proto_num == 6 and "tcp_flags" in packet:
        result.append(f"[{packet['tcp_flags']}]")
    print(" ".join(result))


def print_verbose(packet: dict) -> None:
    if packet.get("ether_type") is not None:
        print(f"    Ethernet: src={packet.get('src_mac', '?')} "
              f"dst={packet.get('dst_mac', '?')} "
              f"type=0x{packet['ether_type']:04x}")

    if packet.get("ip_type") == 4:
        print(f"    IPv4: src={packet['src_ip']} dst={packet['dst_ip']} "
              f"ttl={packet['ttl']} proto={packet['proto']} "
              f"len={packet['ip_length']} id=0x{packet['ip_id']:04x} "
              f"flags={packet['ip_flags']} frag={packet['ip_frag']} "
              f"cksum=0x{packet['ip_checksum']:04x}")
    elif packet.get("ip_type") == 6:
        print(f"    IPv6: src={packet['src_ip']} dst={packet['dst_ip']} "
              f"hop_limit={packet['ttl']} next_header={packet['proto']} "
              f"len={packet['ip_length']} "
              f"flow_label=0x{packet['flow_label']:05x}")

    if packet.get("proto") == 6 and "src_port" in packet:
        print(f"    TCP: sport={packet['src_port']} dport={packet['dst_port']} "
              f"seq={packet['seq']} ack={packet['ack']} "
              f"flags=[{packet['tcp_flags']}] win={packet['window_size']} "
              f"cksum=0x{packet['proto_checksum']:04x}")
    elif packet.get("proto") == 17 and "src_port" in packet:
        print(f"    UDP: sport={packet['src_port']} dport={packet['dst_port']} "
              f"len={packet['length']} "
              f"cksum=0x{packet['proto_checksum']:04x}")


def print_hex(packet_bytes: bytes) -> None:
    width = 16
    for offset in range(0, len(packet_bytes), width):
        chunk = packet_bytes[offset:offset + width]
        hexpart = " ".join(f"{byte:02x}" for byte in chunk)
        asciipart = "".join(chr(byte) if 32 <= byte < 127 else "."
                            for byte in chunk)
        print(f"{offset:04x}  {hexpart:<{width * 3 - 1}}  {asciipart}")


def parse_args():
    parser = argparse.ArgumentParser(prog="sniffer")
    parser.add_argument("-i", metavar="IFACE", type=iface_validator, action="append", required=True, help="интерфейс, на котором захвачен пакет")
    parser.add_argument("-w", metavar="FILE", type=filename_validator, help="запись пакетов в файл, файл для записи")
    parser.add_argument("-c", metavar="N", type=count_validator, help="завершить работу после N пакетов (по умолчанию — работает до Ctrl+C)")
    parser.add_argument("-v", action="store_true", help="подробный режим: вывод полей всех разобранных заголовков")
    parser.add_argument("-x", action="store_true", help="вывод hex-дампа каждого пакета")
    parser.add_argument("--proto", metavar="{tcp|udp}", choices=["tcp", "udp"], action="append", help="фильтрация по протоколу")
    parser.add_argument("--host", metavar="IP", type=ip_validator, action="append",help="совпадает ли хост с адресом получателя или адресом отправителя")
    parser.add_argument("--port", metavar="PORT", type=port_validator, action="append", help="фильтрация по порту отправителя или получателя")
    parser.add_argument("expression", metavar="EXPRESSION", nargs="?", default=None, help="фильтрация условий host, port, type через and")

    args = parser.parse_args()
    if args.expression is not None:
        try:
            args.expression_ast = parse_expression(args.expression)
        except ValueError as exc:
            parser.error(str(exc))
    else:
        args.expression_ast = None
    return args


def count_validator(n: str) -> int:
    try:
        value = int(n)
    except ValueError:
        raise argparse.ArgumentTypeError("Введённая строка не является числом")
    if value > 0:
        return value
    raise argparse.ArgumentTypeError("Число должно быть больше 0")


def port_validator(port: str) -> int:
    try:
        value = int(port)
    except ValueError:
        raise argparse.ArgumentTypeError("Введённая строка не является числом")
    if not 0 <= value <= 65535:
        raise argparse.ArgumentTypeError("Порт должен быть в диапазоне 0..65535")
    return value


def iface_validator(iface: str) -> str:
    if all(iface != name for _, name in socket.if_nameindex()):
        raise argparse.ArgumentTypeError(
            f"Интерфейса с именем {iface} не существует")
    return iface


def filename_validator(filename: str) -> Path:
    if filename == "":
        raise argparse.ArgumentTypeError(
            "Не указан файл pcap в который необходимо записывать")
    if not filename.endswith(".pcap"):
        raise argparse.ArgumentTypeError(
            "Указан не файл pcap в который необходимо записывать")

    path = Path(filename)
    if path.exists() and path.stat().st_size >= 24:
        with path.open("rb") as file:
            magic = struct.unpack("<I", file.read(4))[0]
        if magic not in (0xA1B2C3D4, 0xA1B23C4D):
            raise argparse.ArgumentTypeError(
                f"{path}: не pcap, magic={magic:#010x}")

    return path


def ip_validator(ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    try:
        return ipaddress.ip_address(ip)
    except ValueError:
        raise argparse.ArgumentTypeError("Указан неправильный ip адрес")


if __name__ == "__main__":
    args = parse_args()
    sniff(args.i, args.w, args.c, args.v, args.x, args.proto,
          args.host, args.port, args.expression_ast)
