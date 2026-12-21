"""Escritura de capturas PCAP sintéticas a partir de bytes grabados.

Construye una sesión TCP completa (SYN, datos, FIN) con cabeceras
Ethernet/IPv4/TCP y números de secuencia coherentes, para que tshark la
analice como tráfico normal.
"""
from __future__ import annotations

import socket
import struct
import time
from pathlib import Path

MSS = 1400


def _checksum(datos: bytes) -> int:
    if len(datos) % 2:
        datos += b"\x00"
    s = sum(struct.unpack(f"!{len(datos) // 2}H", datos))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


class EscritorPcap:
    def __init__(self, ruta: Path):
        self.f = open(ruta, "wb")
        self.f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))  # Ethernet

    def paquete(self, ts: float, src: tuple[str, int], dst: tuple[str, int],
                seq: int, ack: int, flags: int, carga: bytes = b"") -> None:
        ip_src, ip_dst = socket.inet_aton(src[0]), socket.inet_aton(dst[0])
        tcp = struct.pack("!HHIIBBHHH", src[1], dst[1], seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
                          5 << 4, flags, 65535, 0, 0)
        pseudo = ip_src + ip_dst + struct.pack("!BBH", 0, 6, len(tcp) + len(carga))
        csum = _checksum(pseudo + tcp + carga)
        tcp = tcp[:16] + struct.pack("!H", csum) + tcp[18:]
        total = 20 + len(tcp) + len(carga)
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0x4000, 64, 6, 0, ip_src, ip_dst)
        ip = ip[:10] + struct.pack("!H", _checksum(ip)) + ip[12:]
        eth = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00"
        trama = eth + ip + tcp + carga
        seg, useg = int(ts), int((ts - int(ts)) * 1_000_000)
        self.f.write(struct.pack("<IIII", seg, useg, len(trama), len(trama)))
        self.f.write(trama)

    def cerrar(self) -> None:
        self.f.close()


def escribir_sesion(ruta: Path, eventos: list[tuple[float, str, bytes]], puerto_servidor: int = 443) -> None:
    """Convierte los bytes grabados (sentido "c2s" o "s2c") en una sesión TCP completa."""
    cli, srv = ("10.0.0.1", 50000), ("10.0.0.2", puerto_servidor)
    sc, ss = 1000, 5000  # números de secuencia iniciales
    SYN, ACK, PSH, FIN = 0x02, 0x10, 0x08, 0x01
    w = EscritorPcap(ruta)
    t0 = eventos[0][0] if eventos else time.time()
    w.paquete(t0 - 0.003, cli, srv, sc, 0, SYN)
    w.paquete(t0 - 0.002, srv, cli, ss, sc + 1, SYN | ACK)
    sc += 1
    ss += 1
    w.paquete(t0 - 0.001, cli, srv, sc, ss, ACK)
    for ts, sentido, datos in eventos:
        for i in range(0, len(datos), MSS):
            trozo = datos[i:i + MSS]
            if sentido == "c2s":
                w.paquete(ts, cli, srv, sc, ss, PSH | ACK, trozo)
                sc += len(trozo)
            else:
                w.paquete(ts, srv, cli, ss, sc, PSH | ACK, trozo)
                ss += len(trozo)
    tf = (eventos[-1][0] if eventos else t0) + 0.001
    w.paquete(tf, cli, srv, sc, ss, FIN | ACK)
    w.paquete(tf + 0.001, srv, cli, ss, sc + 1, FIN | ACK)
    w.paquete(tf + 0.002, cli, srv, sc + 1, ss + 1, ACK)
    w.cerrar()
