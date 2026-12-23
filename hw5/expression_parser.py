import ipaddress
import re


TOKEN_RE = re.compile(r"\(|\)|[^\s()]+")

class ExpressionError(ValueError):
    pass

def tokenize(expression: str) -> list[str]:
    return TOKEN_RE.findall(expression)

class Parser:
    def __init__(self, expression: str):
        self.tokens = tokenize(expression)
        self.pos = 0

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self) -> str:
        token = self.peek()
        if token is None:
            raise ExpressionError("Неожиданный конец выражения")
        self.pos += 1
        return token

    def parse(self):
        if not self.tokens:
            raise ExpressionError("Пустое выражение")
        node = self.parse_or()
        if self.peek() is not None:
            raise ExpressionError(f"Лишний токен: {self.peek()}")
        return node

    def parse_or(self):
        node = self.parse_and()
        while self.peek() is not None and self.peek().lower() == "or":
            self.take()
            node = ("or", node, self.parse_and())
        return node

    def parse_and(self):
        node = self.parse_not()
        while self.peek() is not None and self.peek().lower() == "and":
            self.take()
            node = ("and", node, self.parse_not())
        return node

    def parse_not(self):
        if self.peek() is not None and self.peek().lower() == "not":
            self.take()
            return ("not", self.parse_not())
        return self.parse_primary()

    def parse_primary(self):
        token = self.take()
        low = token.lower()

        if token == "(":
            node = self.parse_or()
            if self.peek() != ")":
                raise ExpressionError("Ожидалась закрывающая скобка")
            self.take()
            return node

        if low in ("tcp", "udp", "ip", "ip6"):
            return (low,)

        if low in ("src", "dst"):
            keyword = self.take().lower()
            if keyword not in ("host", "net", "port"):
                raise ExpressionError(
                    f"Некорректный примитив после {low}: {keyword}"
                )
            return self.parse_value_node(keyword, low)

        if low in ("host", "net", "port"):
            return self.parse_value_node(low, None)

        raise ExpressionError(f"Неизвестный примитив: {token}")

    def parse_value_node(self, kind: str, direction: str | None):
        value = self.take()

        if kind == "host":
            try:
                address = ipaddress.ip_address(value)
            except ValueError:
                raise ExpressionError(f"Некорректный IP-адрес: {value}")
            return ("host", direction, address)

        if kind == "net":
            try:
                network = ipaddress.ip_network(value, strict=False)
            except ValueError:
                raise ExpressionError(f"Некорректная сеть: {value}")
            return ("net", direction, network)

        try:
            port = int(value)
        except ValueError:
            raise ExpressionError(f"Некорректный порт: {value}")
        if not 0 <= port <= 65535:
            raise ExpressionError(f"Порт вне диапазона 0..65535: {value}")
        return ("port", direction, port)


def parse_expression(expression: str):
    return Parser(expression).parse()


def _pick_addresses(packet: dict, direction: str | None) -> list:
    if direction == "src":
        addresses = [packet.get("src_ip")]
    elif direction == "dst":
        addresses = [packet.get("dst_ip")]
    else:
        addresses = [packet.get("src_ip"), packet.get("dst_ip")]
    return [addr for addr in addresses if addr is not None]


def _pick_ports(packet: dict, direction: str | None) -> list[int]:
    if direction == "src":
        ports = [packet.get("src_port")]
    elif direction == "dst":
        ports = [packet.get("dst_port")]
    else:
        ports = [packet.get("src_port"), packet.get("dst_port")]
    return [port for port in ports if port is not None]


def match_expression(node, packet: dict) -> bool:
    kind = node[0]

    if kind == "and":
        return match_expression(node[1], packet) and match_expression(node[2], packet)
    if kind == "or":
        return match_expression(node[1], packet) or match_expression(node[2], packet)
    if kind == "not":
        return not match_expression(node[1], packet)

    if kind == "tcp":
        return packet.get("proto") == 6
    if kind == "udp":
        return packet.get("proto") == 17
    if kind == "ip":
        return packet.get("ip_type") == 4
    if kind == "ip6":
        return packet.get("ip_type") == 6

    if kind == "host":
        _, direction, address = node
        return any(ip == address for ip in _pick_addresses(packet, direction))

    if kind == "net":
        _, direction, network = node
        return any(
            ip.version == network.version and ip in network
            for ip in _pick_addresses(packet, direction)
        )

    if kind == "port":
        _, direction, port = node
        return port in _pick_ports(packet, direction)

    raise ExpressionError(f"Неизвестный узел выражения: {kind}")
