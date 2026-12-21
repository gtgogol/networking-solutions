import argparse, socket, sys, ipaddress, select
from packet_parser import parse_packet



def sniff(ifaces: list[str], write_file: str, n: int, is_verbose: bool, is_need_hex_dump: bool,
          protos: list[str], hostes: list[ipaddress.IPv4Address | ipaddress.IPv6Address], portes: list[int], expression) -> None:
    sockets = {}
    for iface in ifaces:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
        sock.bind((iface, 0))
        sock.settimeout(1.0)
        sockets[sock] = iface
    
    while True:
        try:
            readable, _, _ = select.select(sockets, [], [], 1.0)
            for sock in readable:
                if n is not None and n <= 0:
                    break

                iface = sockets[sock]
                packet_bytes = sock.recv(65535)
                packet = parse_packet(packet_bytes, write_file)

                n -= 1
        except socket.timeout:
            continue
        except KeyboardInterrupt:
            sys.exit("Остановка сниффера...")
        finally:
            sock.close()

        if n is not None and n <= 0:
            break


def parse_args():
    parser = argparse.ArgumentParser(prog="sniffer")
    parser.add_argument("-i", metavar="IFACE", type=iface_validator, action="append",required=True, help="интерфейс, на котором захвачен пакет")
    parser.add_argument("-w", metavar="FILE",type=filename_validator, help="запись пакетов в файл, файл для записи")
    parser.add_argument("-c", metavar="N", type=count_validator, help="завершить работу после N пакетов (по умолчанию — работает до Ctrl+C)")
    parser.add_argument("-v", action="store_true", help="подробный режим: вывод полей всех разобранных заголовков")
    parser.add_argument("-x", action="store_true", help="вывод hex-дампа каждого пакета")
    parser.add_argument("--proto", metavar="{tcp|udp}", choices=["tcp", "udp"], action="append", help="фильтрация по протоколу")
    parser.add_argument("--host", metavar="IP", type=ip_validator, action="append", help="проверяет совпадает ли хост с адресом получателя или адресом отправителя")
    parser.add_argument("--port", metavar="PORT", type=int, action="append", help="фильтрацию по порту отправителя получателя")
    parser.add_argument("expression", metavar="EXPRESSION", default=None, help="фильтрация условий host, port, type через and")
    args = parser.parse_args()
    return args

def count_validator(n: str) -> int:
    try:
        n = int(n)
    except ValueError:
        raise argparse.ArgumentTypeError("Введённая строка не является числом")
    if n > 0:
        return n
    else:
        raise argparse.ArgumentTypeError("Число должно быть больше 0")

def iface_validator(iface: str) -> str:
    if all(args.i != name for _, name in socket.if_nameindex()):
        raise argparse.ArgumentTypeError(f"Интерфейса с именем {iface} не существует")
    return iface

def filename_validator(filename: str) -> str:
    if args.w == "":
        raise argparse.ArgumentTypeError("Не указан файл pcap в который необходимо записывать")
    return filename

def ip_validator(ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    try:
        return ipaddress.ip_address(ip)
    except ValueError:
        raise argparse.ArgumentTypeError("Указан неправильный ip адрес")


if __name__ == "__main__":
    args = parse_args()