"""Genera capturas PCAP de TLS para pruebas, sin Wireshark ni privilegios.

Lanza `openssl s_server` y `openssl s_client` en 127.0.0.1 y pone en medio un
relé TCP que copia los bytes y los graba. Después escribe un PCAP con cabeceras
Ethernet/IPv4/TCP sintéticas (con números de secuencia coherentes), que
tshark/Wireshark analizan como tráfico normal.

Uso:
    python herramientas/generar_capturas_tls.py --openssl RUTA_OPENSSL --salida capturas/tls
"""
from __future__ import annotations

import argparse
import json
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from pcap_sintetico import escribir_sesion  # noqa: E402  (módulo hermano)

# nombre -> (argumentos del servidor, argumentos del cliente, tipo de certificado, resultado esperado)
ESCENARIOS: dict[str, dict] = {
    "tls13_mlkem_conforme": {
        "servidor": ["-tls1_3", "-groups", "X25519MLKEM768", "-ciphersuites", "TLS_AES_256_GCM_SHA384"],
        "cliente": ["-tls1_3", "-groups", "X25519MLKEM768"],
        "cert": "ec",
        "esperado": {"MEDIA": "CONFORME", "ALTA": "CONFORME"},
    },
    "tls13_x25519_heredado": {
        "servidor": ["-tls1_3", "-groups", "X25519"],
        "cliente": ["-tls1_3", "-groups", "X25519"],
        "cert": "ec",
        "esperado": {"MEDIA": "CONFORME CON AVISO", "ALTA": "CONFORME CON AVISO"},
    },
    "tls12_ecdhe_ecdsa_heredado": {
        "servidor": ["-tls1_2", "-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256", "-groups", "P-256"],
        "cliente": ["-tls1_2"],
        "cert": "ec",
        "esperado": {"MEDIA": "CONFORME CON AVISO", "ALTA": "CONFORME CON AVISO"},
    },
    "tls12_ecdhe_rsa_no_alta": {
        "servidor": ["-tls1_2", "-cipher", "ECDHE-RSA-AES256-GCM-SHA384", "-groups", "P-384"],
        "cliente": ["-tls1_2"],
        "cert": "rsa",
        "esperado": {"MEDIA": "CONFORME CON AVISO", "ALTA": "NO CONFORME"},
    },
    "tls12_cert_rsa2048_no_conforme": {
        "servidor": ["-tls1_2", "-cipher", "ECDHE-RSA-AES256-GCM-SHA384", "-groups", "P-384"],
        "cliente": ["-tls1_2"],
        "cert": "rsa2048",
        "esperado": {"MEDIA": "NO CONFORME", "ALTA": "NO CONFORME"},
    },
    "tls12_cert_sha1_no_conforme": {
        "servidor": ["-tls1_2", "-cipher", "ECDHE-RSA-AES256-GCM-SHA384:@SECLEVEL=0", "-groups", "P-384"],
        "cliente": ["-tls1_2", "-cipher", "DEFAULT:@SECLEVEL=0"],
        "cert": "rsa_sha1",
        "esperado": {"MEDIA": "NO CONFORME", "ALTA": "NO CONFORME"},
    },
    "tls12_dhe_ffdhe3072_heredado": {
        "servidor": ["-tls1_2", "-cipher", "DHE-RSA-AES256-GCM-SHA384"],
        "cliente": ["-tls1_2", "-cipher", "DHE-RSA-AES256-GCM-SHA384"],
        "cert": "rsa",
        "dh": "ffdhe3072",
        "esperado": {"MEDIA": "CONFORME CON AVISO", "ALTA": "NO CONFORME"},
    },
    "tls12_dhe_ffdhe2048_no_conforme": {
        "servidor": ["-tls1_2", "-cipher", "DHE-RSA-AES256-GCM-SHA384"],
        "cliente": ["-tls1_2", "-cipher", "DHE-RSA-AES256-GCM-SHA384"],
        "cert": "rsa",
        "dh": "ffdhe2048",
        "esperado": {"MEDIA": "NO CONFORME", "ALTA": "NO CONFORME"},
    },
    "tls12_aes_cbc_sha_no_conforme": {
        "servidor": ["-tls1_2", "-cipher", "AES256-SHA"],
        "cliente": ["-tls1_2", "-cipher", "AES256-SHA"],
        "cert": "rsa",
        "esperado": {"MEDIA": "NO CONFORME", "ALTA": "NO CONFORME"},
    },
    "tls10_no_conforme": {
        "servidor": ["-tls1", "-cipher", "DEFAULT:@SECLEVEL=0"],
        "cliente": ["-tls1", "-cipher", "DEFAULT:@SECLEVEL=0"],
        "cert": "rsa",
        "esperado": {"MEDIA": "NO CONFORME", "ALTA": "NO CONFORME"},
    },
    "tls_handshake_fallido": {
        "servidor": ["-tls1_2"],
        "cliente": ["-tls1_3"],
        "cert": "rsa",
        "esperado": {"MEDIA": "INDETERMINADO", "ALTA": "INDETERMINADO"},
    },
}


# --------------------------------------------------------------------------- relé
def _puerto_libre() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def rele(escucha: socket.socket, puerto_destino: int, eventos: list, listo: threading.Event) -> None:
    listo.set()
    escucha.settimeout(20)
    try:
        cliente, _ = escucha.accept()
    except socket.timeout:
        return
    servidor = socket.create_connection(("127.0.0.1", puerto_destino), timeout=10)
    pares = {cliente: (servidor, "c2s"), servidor: (cliente, "s2c")}
    abiertos = {cliente, servidor}
    limite = time.time() + 20
    while abiertos and time.time() < limite:
        legibles, _, _ = select.select(list(abiertos), [], [], 0.5)
        for s in legibles:
            try:
                datos = s.recv(65536)
            except OSError:
                datos = b""
            otro, sentido = pares[s]
            if not datos:
                abiertos.discard(s)
                try:
                    otro.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                continue
            eventos.append((time.time(), sentido, datos))
            try:
                otro.sendall(datos)
            except OSError:
                abiertos.discard(otro)
    cliente.close()
    servidor.close()


# --------------------------------------------------------------------------- openssl
def crear_certificados(openssl: str, carpeta: Path) -> dict[str, tuple[Path, Path]]:
    """Certificados autofirmados. RSA de 3072 bits para cumplir la guía; los demás, para los casos
    no conformes (clave RSA de 2048 bits y firma con SHA-1)."""
    certs = {}
    for tipo, clave in (("rsa", ["-newkey", "rsa:3072", "-sha256"]),
                        ("rsa2048", ["-newkey", "rsa:2048", "-sha256"]),
                        ("rsa_sha1", ["-newkey", "rsa:3072", "-sha1"]),
                        ("ec", ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"])):
        cert, key = carpeta / f"{tipo}.crt", carpeta / f"{tipo}.key"
        subprocess.run([openssl, "req", "-x509", *clave, "-nodes", "-days", "30",
                        "-subj", "/CN=servidor.test", "-keyout", str(key), "-out", str(cert)],
                       check=True, capture_output=True)
        certs[tipo] = (cert, key)
    return certs


def crear_grupos_dh(openssl: str, carpeta: Path) -> dict[str, Path]:
    """Parámetros DHE estándar para `s_server -dhparam`."""
    grupos = {}
    for nombre in ("ffdhe2048", "ffdhe3072"):
        ruta = carpeta / f"{nombre}.pem"
        subprocess.run([openssl, "genpkey", "-genparam", "-algorithm", "DH", "-pkeyopt", f"group:{nombre}",
                        "-out", str(ruta)], check=True, capture_output=True)
        grupos[nombre] = ruta
    return grupos


def ejecutar_escenario(openssl: str, nombre: str, esc: dict, certs, grupos, salida: Path) -> bool:
    puerto_srv, puerto_rele = _puerto_libre(), _puerto_libre()
    cert, key = certs[esc["cert"]]
    dh = ["-dhparam", str(grupos[esc["dh"]])] if esc.get("dh") else []
    srv = subprocess.Popen(
        [openssl, "s_server", "-accept", f"127.0.0.1:{puerto_srv}", "-cert", str(cert), "-key", str(key),
         "-naccept", "1", "-quiet", *dh, *esc["servidor"]],
        # En Windows, openssl se bloquea si stdin es una tubería: se usa DEVNULL.
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    time.sleep(0.7)
    eventos: list = []
    escucha = socket.socket()
    escucha.bind(("127.0.0.1", puerto_rele))
    escucha.listen(1)
    listo = threading.Event()
    hilo = threading.Thread(target=rele, args=(escucha, puerto_srv, eventos, listo), daemon=True)
    hilo.start()
    listo.wait()
    try:
        subprocess.run(
            [openssl, "s_client", "-connect", f"127.0.0.1:{puerto_rele}", "-servername", "servidor.test",
             *esc["cliente"]],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=15,
        )
    except subprocess.TimeoutExpired:
        pass
    hilo.join(timeout=20)
    escucha.close()
    srv.kill()
    srv.wait()
    if not eventos:
        print(f"  {nombre}: sin tráfico grabado", file=sys.stderr)
        return False
    escribir_sesion(salida / f"{nombre}.pcap", eventos)
    return True


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--openssl", default="openssl", help="ejecutable de OpenSSL 3.5 o superior")
    ap.add_argument("--salida", default="capturas/tls", help="carpeta de salida")
    args = ap.parse_args()
    salida = Path(args.salida)
    salida.mkdir(parents=True, exist_ok=True)
    esperados = {}
    with tempfile.TemporaryDirectory() as tmp:
        certs = crear_certificados(args.openssl, Path(tmp))
        grupos = crear_grupos_dh(args.openssl, Path(tmp))
        for nombre, esc in ESCENARIOS.items():
            ok = ejecutar_escenario(args.openssl, nombre, esc, certs, grupos, salida)
            print(f"{'OK ' if ok else 'ERR'} {nombre}")
            if ok:
                esperados[nombre] = {"servidor": esc["servidor"], "cliente": esc["cliente"],
                                     "certificado": esc["cert"], "grupo_dh": esc.get("dh"),
                                     "esperado": esc["esperado"]}
    (salida / "esperados.json").write_text(json.dumps(esperados, indent=2, ensure_ascii=False), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
