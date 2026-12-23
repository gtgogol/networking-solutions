import struct, os
from pathlib import Path

MAGIC, VERSION_MAJOR, VERSION_MINOR = 0xA1B2C3D4, 2, 4
THISZONE, SIGFIGS, SNAPLEN, NETWORK_TYPE = 0, 0, 65535, 1

def write_pcap(path: Path, time_sec: int, time_usec: int, packet_bytes: bytes):
    header_bytes = struct.pack("<IHHiIII", MAGIC, VERSION_MAJOR, VERSION_MINOR, \
                                       THISZONE, SIGFIGS, SNAPLEN, NETWORK_TYPE)
    if not path.exists():
        with path.open("wb") as f:
            f.write(header_bytes)
    
    with path.open("r+b") as file:
        header = file.read(24)
        if len(header) < 24:                   # существующий файл был короче/пуст
            file.seek(0)
            file.write(header_bytes)

        file.seek(0, os.SEEK_END)
        len_writed_bytes = min(len(packet_bytes), SNAPLEN)
        base_header_bytes = struct.pack("<IIII", time_sec, time_usec, len_writed_bytes, len(packet_bytes))
        file.write(base_header_bytes)
        file.write(packet_bytes[:SNAPLEN])
        