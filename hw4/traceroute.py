import argparse, ipaddress, random, socket, re
from scapy.all import IP, IPv6, UDP, TCP, ICMP, ICMPv6EchoRequest, sr1, sr, DNS, DNSQR

SRC_PORT = random.randint(30000, 65535)
MAIN_WHOIS_ADDR = "whois.iana.org"
WHOIS_PORT = 43
AS_FIELDS = ("origin:", "originas:", "aut-num:")

def parse_args():
    parser = argparse.ArgumentParser(prog="traceroute")
    parser.add_argument("-t", type=float, default=2.0, help="таймаут ожидания ответа (по умолчанию 2с), с")
    parser.add_argument("-p", type=int, help="порт для tcp или udp")
    parser.add_argument("-n", type=int, default=32, help="максимальное количество запросов(ttl, максимальное число 255)")
    parser.add_argument("-v", action="store_true", help="вывод номера автономной системы для каждого ip-адреса")
    parser.add_argument("ip", help="IP адрес (IPv4 или IPv6)")
    parser.add_argument("proto", choices=["tcp", "udp", "icmp"])
    args = parser.parse_args()
    if args.proto in ("tcp", "udp") and args.p is None:
        args.p = 80 if args.proto == "tcp" else 30000
    return args

def trace(ip: str, port: int, proto: str, total_ttl: int = 32, timeout: int = 2, is_need_whois: bool = False):
    is_ipv6 = isinstance(ipaddress.ip_address(ip), ipaddress.IPv6Address)

    for ttl in range(1, total_ttl + 1):
        for _ in range(3):
            packet = build_packet(ip, port, proto, ttl, is_ipv6)
            response = sr1(packet, timeout=timeout, verbose=0)
            if response is not None:
                break

        if response is None:
            yield (ttl, None, None, None)
            continue

        as_number = None
        if is_need_whois:
            as_number = get_as(response.src)

        response_time = (response.time - packet.sent_time) * 1000
        yield (ttl, response.src, response_time, as_number)
        if response.src == ip:
            break

def trace_asyns(ip: str, port: int, proto: str, total_ttl: int = 64, timeout: int = 2, is_need_whois: bool = False):
    is_ipv6 = isinstance(ipaddress.ip_address(ip), ipaddress.IPv6Address)

    packets = [build_packet(ip, port, proto, ttl, is_ipv6) for ttl in range(1, total_ttl + 1)]
    answered, unanswered = sr(packets, timeout=timeout, verbose=0)

    ttl_field = "hlim" if is_ipv6 else "ttl"
    results = {}
    for sent, recv in answered:
        ttl = getattr(sent, ttl_field)
        response_time = (recv.time - sent.sent_time) * 1000
        results[ttl] = (recv.src, response_time)

    for ttl in range(1, total_ttl + 1):
        resp_result = results.get(ttl, (None, None))
        as_number = None
        if is_need_whois and resp_result != (None, None):
            as_number = get_as(resp_result[0])
        yield (ttl, *resp_result, as_number)
        if resp_result[0] == ip:
            break

def build_packet(ip_addr: str, port: int, proto: str, ttl: int, is_ipv6: bool):
    ip_packet = IPv6(dst=ip_addr, hlim=ttl) if is_ipv6 else IP(dst=ip_addr, ttl=ttl)
    
    if proto == "icmp":
        transport_packet = ICMPv6EchoRequest(id=0x1111, seq=ttl) if is_ipv6 \
             else ICMP(type=8, id=0x1111, seq=ttl)
    elif proto == "udp":
        transport_packet = UDP(sport=SRC_PORT + ttl, dport=port)
        if port == 53:
            transport_packet /= DNS(rd=1, qd=DNSQR(qname="ya.ru"))
    elif proto == "tcp":
        transport_packet = TCP(sport=SRC_PORT + ttl, dport=port,
                               flags="S", seq=random.randint(0, 2**32 - 1))
        
    return ip_packet / transport_packet

def get_as(ip: str) -> int:
    if ipaddress.ip_address(ip).is_private:
        return "local"
    try:
        server = find_whois_provider(ip)
        if not server:
            return "?"
        query = f"n + {ip}" if "arin" in server else ip
        for line in whois(server, query).splitlines():
            if line.lower().startswith(AS_FIELDS):
                as_match = re.search(r"(AS)?(\d+)", line.split(":", 1)[1], re.IGNORECASE)
                if as_match:
                    return as_match.group(2)
    except OSError:
        pass
    return "?"


def find_whois_provider(ip):
    for line in whois(MAIN_WHOIS_ADDR, ip).splitlines():
        if line.lower().startswith("refer:"):
            return line.split(":", 1)[1].strip()
    return None

def whois(server: str, query: str, timeout:int = 2):
    with socket.create_connection((server, 43), timeout=timeout) as sock:
        sock.sendall((query + "\r\n").encode())
        data = b""
        while chunk := sock.recv(4096):
            data += chunk
    return data.decode(errors="replace")

if __name__ == "__main__":
    args = parse_args()
    for ttl, ip, response_time, as_number in trace_asyns(args.ip, args.p, args.proto, args.n, args.t, args.v):
        if ip is None:
            print(f"{ttl} *")
        else:
            print(f"{ttl} {ip} {response_time:.0f}ms {as_number if args.v else ''}")