"""Genera capturas PCAP de SSH para pruebas, sin sshd ni privilegios.

El CLIENTE es el OpenSSH real del sistema (ssh.exe, 9.9 o superior para ML-KEM).
El SERVIDOR es un servidor mínimo escrito aquí que solo implementa la parte en
claro de la negociación: banner, SSH_MSG_KEXINIT con las listas de algoritmos
de cada escenario y, para group-exchange, SSH_MSG_KEX_DH_GEX_GROUP con un
módulo del tamaño indicado. Después cierra la conexión.

Es suficiente para auditar la negociación, que es lo único visible en claro.
Limitación: el módulo GEX es un número impar del tamaño pedido, NO un primo
real (el cliente solo comprueba el tamaño antes de seguir). Para capturas de
laboratorio con un sshd real, ver el plan de pruebas.

Uso:
    python herramientas/generar_capturas_ssh.py --ssh "C:\\Program Files\\Git\\usr\\bin\\ssh.exe"
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

from pcap_sintetico import escribir_sesion  # módulo hermano

SSH_MSG_KEXINIT = 20
SSH_MSG_KEX_DH_GEX_GROUP = 31

# Listas por defecto de un servidor OpenSSH 10
SERVIDOR_POR_DEFECTO = {
    "kex": ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256",
            "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
            "diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512",
            "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256",
            "ext-info-s", "kex-strict-s-v00@openssh.com"],
    "clave_host": ["ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512", "rsa-sha2-256"],
    "cifrado": ["chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com",
                "aes128-ctr", "aes192-ctr", "aes256-ctr"],
    "mac": ["umac-64-etm@openssh.com", "umac-128-etm@openssh.com", "hmac-sha2-256-etm@openssh.com",
            "hmac-sha2-512-etm@openssh.com", "hmac-sha1-etm@openssh.com", "umac-64@openssh.com",
            "umac-128@openssh.com", "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1"],
}


def _servidor(**cambios) -> dict:
    listas = {k: list(v) for k, v in SERVIDOR_POR_DEFECTO.items()}
    listas.update(cambios)
    return listas


ESCENARIOS: dict[str, dict] = {
    "ssh_mlkem_ecdsa_gcm_heredado": {
        "servidor": _servidor(kex=["mlkem768x25519-sha256"], clave_host=["ecdsa-sha2-nistp256"],
                              cifrado=["aes256-gcm@openssh.com"], mac=["hmac-sha2-256"]),
        "esperado": {"MEDIA": "CONFORME CON AVISO", "ALTA": "CONFORME CON AVISO"},
    },
    "ssh_openssh_por_defecto_no_conforme": {
        "servidor": _servidor(),
        "esperado": {"MEDIA": "NO CONFORME", "ALTA": "NO CONFORME"},
    },
    "ssh_ecdh_ctr_sha2_heredado": {
        "servidor": _servidor(kex=["ecdh-sha2-nistp384"], clave_host=["ecdsa-sha2-nistp384"],
                              cifrado=["aes256-ctr"], mac=["hmac-sha2-512"]),
        "esperado": {"MEDIA": "CONFORME CON AVISO", "ALTA": "CONFORME CON AVISO"},
    },
    "ssh_ctr_con_sha1_no_conforme": {
        "servidor": _servidor(kex=["ecdh-sha2-nistp256"], clave_host=["ecdsa-sha2-nistp256"],
                              cifrado=["aes128-ctr"], mac=["hmac-sha1"]),
        "esperado": {"MEDIA": "NO CONFORME", "ALTA": "NO CONFORME"},
    },
    "ssh_gex_2048_no_conforme": {
        "servidor": _servidor(kex=["diffie-hellman-group-exchange-sha256"], clave_host=["ecdsa-sha2-nistp256"],
                              cifrado=["aes256-gcm@openssh.com"]),
        "gex_bits": 2048,
        "esperado": {"MEDIA": "NO CONFORME", "ALTA": "NO CONFORME"},
    },
    "ssh_gex_3072_heredado": {
        "servidor": _servidor(kex=["diffie-hellman-group-exchange-sha256"], clave_host=["ecdsa-sha2-nistp256"],
                              cifrado=["aes256-gcm@openssh.com"]),
        "gex_bits": 3072,
        "esperado": {"MEDIA": "CONFORME CON AVISO", "ALTA": "CONFORME CON AVISO"},
    },
    "ssh_version_1_99_no_conforme": {
        "servidor": _servidor(kex=["mlkem768x25519-sha256"], clave_host=["ecdsa-sha2-nistp256"],
                              cifrado=["aes256-gcm@openssh.com"]),
        "banner": b"SSH-1.99-ServidorPrueba_1.0\r\n",
        "esperado": {"MEDIA": "NO CONFORME", "ALTA": "NO CONFORME"},
    },
    "ssh_sin_kexinit": {
        "servidor": _servidor(),
        "cerrar_tras_banner": True,
        "esperado": {"MEDIA": "INDETERMINADO", "ALTA": "INDETERMINADO"},
    },
}


# --------------------------------------------------------------------------- protocolo SSH mínimo
def _lista(nombres: list[str]) -> bytes:
    datos = ",".join(nombres).encode()
    return struct.pack("!I", len(datos)) + datos


def _mpint(n: int) -> bytes:
    datos = n.to_bytes((n.bit_length() + 8) // 8, "big")  # byte extra: signo positivo
    return struct.pack("!I", len(datos)) + datos


def _paquete(carga: bytes) -> bytes:
    relleno = 8 - ((len(carga) + 5) % 8)
    if relleno < 4:
        relleno += 8
    return struct.pack("!IB", len(carga) + relleno + 1, relleno) + carga + os.urandom(relleno)


def kexinit(listas: dict) -> bytes:
    carga = bytes([SSH_MSG_KEXINIT]) + os.urandom(16)
    carga += _lista(listas["kex"]) + _lista(listas["clave_host"])
    carga += _lista(listas["cifrado"]) * 2 + _lista(listas["mac"]) * 2
    carga += _lista(["none"]) * 2 + _lista([]) * 2 + b"\x00" + b"\x00" * 4
    return _paquete(carga)


def gex_group(bits: int) -> bytes:
    p = (1 << (bits - 1)) | secrets.randbits(bits - 1) | 1  # impar, del tamaño pedido (no es primo)
    return _paquete(bytes([SSH_MSG_KEX_DH_GEX_GROUP]) + _mpint(p) + _mpint(2))


class Conexion:
    def __init__(self, s: socket.socket, eventos: list):
        self.s, self.eventos = s, eventos

    def enviar(self, datos: bytes) -> None:
        self.eventos.append((time.time(), "s2c", datos))
        self.s.sendall(datos)

    def _exacto(self, n: int) -> bytes:
        datos = b""
        while len(datos) < n:
            trozo = self.s.recv(n - len(datos))
            if not trozo:
                raise ConnectionError("el cliente ha cerrado")
            datos += trozo
        return datos

    def leer_linea(self) -> bytes:
        linea = b""
        while not linea.endswith(b"\n"):
            linea += self._exacto(1)
        self.eventos.append((time.time(), "c2s", linea))
        return linea

    def leer_paquete(self) -> bytes:
        cabecera = self._exacto(4)
        resto = self._exacto(struct.unpack("!I", cabecera)[0])
        self.eventos.append((time.time(), "c2s", cabecera + resto))
        return resto[1:]


def servidor(escucha: socket.socket, esc: dict, eventos: list) -> None:
    escucha.settimeout(15)
    try:
        s, _ = escucha.accept()
    except socket.timeout:
        return
    s.settimeout(10)
    c = Conexion(s, eventos)
    try:
        c.enviar(esc.get("banner", b"SSH-2.0-ServidorPrueba_1.0\r\n"))
        c.leer_linea()
        if esc.get("cerrar_tras_banner"):
            return
        c.enviar(kexinit(esc["servidor"]))
        c.leer_paquete()                       # KEXINIT del cliente
        if esc.get("gex_bits"):
            c.leer_paquete()                   # KEX_DH_GEX_REQUEST
            c.enviar(gex_group(esc["gex_bits"]))
        c.leer_paquete()                       # primer mensaje del intercambio de claves
    except (OSError, ConnectionError):
        pass
    finally:
        s.close()


def ejecutar_escenario(ssh: str, nombre: str, esc: dict, salida: Path) -> bool:
    escucha = socket.socket()
    escucha.bind(("127.0.0.1", 0))
    escucha.listen(1)
    puerto = escucha.getsockname()[1]
    eventos: list = []
    hilo = threading.Thread(target=servidor, args=(escucha, esc, eventos), daemon=True)
    hilo.start()
    try:
        subprocess.run(
            [ssh, "-F", "/dev/null", "-p", str(puerto), "-o", "BatchMode=yes",
             "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
             "-o", "ConnectTimeout=5", "prueba@127.0.0.1", "exit"],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=20,
        )
    except subprocess.TimeoutExpired:
        pass
    hilo.join(timeout=15)
    escucha.close()
    if not eventos:
        print(f"  {nombre}: sin tráfico grabado", file=sys.stderr)
        return False
    escribir_sesion(salida / f"{nombre}.pcap", eventos, puerto_servidor=22)
    return True


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ssh", default="ssh", help="cliente OpenSSH (9.9 o superior)")
    ap.add_argument("--salida", default="capturas/ssh", help="carpeta de salida")
    args = ap.parse_args()
    salida = Path(args.salida)
    salida.mkdir(parents=True, exist_ok=True)
    esperados = {}
    for nombre, esc in ESCENARIOS.items():
        ok = ejecutar_escenario(args.ssh, nombre, esc, salida)
        print(f"{'OK ' if ok else 'ERR'} {nombre}")
        if ok:
            esperados[nombre] = {
                "servidor": esc["servidor"],
                "banner": esc.get("banner", b"SSH-2.0-ServidorPrueba_1.0\r\n").decode().strip(),
                "gex_bits": esc.get("gex_bits"),
                "esperado": esc["esperado"],
            }
    (salida / "esperados.json").write_text(json.dumps(esperados, indent=2, ensure_ascii=False), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
