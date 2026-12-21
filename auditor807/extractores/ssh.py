"""Extracción de parámetros SSH a partir de los paquetes que devuelve tshark.

Lo visible en claro en una captura SSH es:
- el banner de cada extremo ("SSH-2.0-...") -> versión del protocolo;
- los SSH_MSG_KEXINIT de cliente y servidor -> listas de algoritmos;
- en group-exchange, el SSH_MSG_KEX_DH_GEX_GROUP -> tamaño del módulo.

El algoritmo negociado de cada categoría es el primero de la lista del
cliente que también está en la del servidor (RFC 4253, apartado 7.1).
Desde SSH_MSG_NEWKEYS todo va cifrado.
"""
from __future__ import annotations

from ..modelo import Conexion
from ..tshark import Paquete, leer_paquetes

FILTRO = "ssh.protocol || ssh.message_code == 20 || ssh.dh_gex.p"

CAMPOS = [
    "frame.number", "tcp.stream",
    "ip.src", "ip.dst", "ipv6.src", "ipv6.dst", "tcp.srcport", "tcp.dstport",
    "ssh.direction",
    "ssh.protocol",
    "ssh.message_code",
    "ssh.kex_algorithms",
    "ssh.server_host_key_algorithms",
    "ssh.encryption_algorithms_client_to_server",
    "ssh.encryption_algorithms_server_to_client",
    "ssh.mac_algorithms_client_to_server",
    "ssh.mac_algorithms_server_to_client",
    "ssh.dh_gex.p",
]

# Pseudoalgoritmos que se anuncian en la lista de kex pero no son métodos de intercambio
PSEUDO_KEX = ("ext-info-", "kex-strict-", "kex-guess")

# Con un cifrado AEAD el MAC negociado no se usa (RFC 5647; OpenSSH)
AEAD = ("aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com",
        "AEAD_AES_128_GCM", "AEAD_AES_256_GCM")

MSG_KEXINIT = "20"


def _primero(p: Paquete, campo: str) -> str | None:
    v = p.get(campo, [])
    return v[0] if v else None


def _lista(p: Paquete, campo: str) -> list[str]:
    salida: list[str] = []
    for bruto in p.get(campo, []):
        for nombre in bruto.split(","):
            nombre = nombre.strip()
            if nombre and nombre not in salida:
                salida.append(nombre)
    return salida


def _es_servidor(p: Paquete) -> bool:
    """ssh.direction es True en los paquetes que envía el servidor."""
    return (_primero(p, "ssh.direction") or "").lower() in ("true", "1")


def _extremo(p: Paquete, origen: bool) -> str:
    sufijo = "src" if origen else "dst"
    ip = _primero(p, f"ip.{sufijo}")
    ip6 = _primero(p, f"ipv6.{sufijo}")
    puerto = _primero(p, f"tcp.{sufijo}port") or "?"
    if ip:
        return f"{ip}:{puerto}"
    return f"[{ip6}]:{puerto}" if ip6 else f"?:{puerto}"


def version_de_banner(banner: str) -> str | None:
    """'SSH-2.0-OpenSSH_10.2' -> '2.0'. None si no tiene el formato esperado."""
    partes = banner.strip().split("-", 2)
    if len(partes) < 3 or partes[0] != "SSH":
        return None
    return partes[1]


def negociar(cliente: list[str], servidor: list[str]) -> str | None:
    """Primer algoritmo del cliente que también ofrece el servidor (RFC 4253 7.1)."""
    return next((a for a in cliente if a in servidor), None)


def conexiones_desde_paquetes(paquetes: list[Paquete]) -> list[Conexion]:
    flujos: dict[str, list[Paquete]] = {}
    for p in paquetes:
        clave = _primero(p, "tcp.stream") or "0"
        flujos.setdefault(clave, []).append(p)
    conexiones = [_analizar_flujo(k, sorted(v, key=lambda p: int(_primero(p, "frame.number") or 0)))
                  for k, v in flujos.items()]
    conexiones.sort(key=lambda c: int(c.id) if c.id.isdigit() else 0)
    return conexiones


def _analizar_flujo(flujo: str, paquetes: list[Paquete]) -> Conexion:
    ref = paquetes[0]
    if _es_servidor(ref):
        cliente, servidor = _extremo(ref, False), _extremo(ref, True)
    else:
        cliente, servidor = _extremo(ref, True), _extremo(ref, False)
    con = Conexion(id=flujo, protocolo="ssh", cliente=cliente, servidor=servidor)

    banner_srv = next((_primero(p, "ssh.protocol") for p in paquetes
                       if _es_servidor(p) and _primero(p, "ssh.protocol")), None)
    banner_cli = next((_primero(p, "ssh.protocol") for p in paquetes
                       if not _es_servidor(p) and _primero(p, "ssh.protocol")), None)
    kex_srv = next((p for p in paquetes if _es_servidor(p) and MSG_KEXINIT in p.get("ssh.message_code", [])), None)
    kex_cli = next((p for p in paquetes if not _es_servidor(p) and MSG_KEXINIT in p.get("ssh.message_code", [])), None)

    if banner_srv:
        con.nombre_servidor = banner_srv  # en SSH se muestra el banner del servidor
        version = version_de_banner(banner_srv)
        con.negociado["version"] = [version] if version else [banner_srv]
    else:
        con.notas.append("No se ha observado el banner del servidor.")
    if banner_cli:
        version_cli = version_de_banner(banner_cli)
        con.ofrecido["version"] = [version_cli or banner_cli]

    if kex_cli is not None:
        con.ofrecido.update({
            "kex": [a for a in _lista(kex_cli, "ssh.kex_algorithms") if not a.startswith(PSEUDO_KEX)],
            "clave_host": _lista(kex_cli, "ssh.server_host_key_algorithms"),
            "cifrado": _lista(kex_cli, "ssh.encryption_algorithms_client_to_server"),
            "mac": _lista(kex_cli, "ssh.mac_algorithms_client_to_server"),
        })

    if kex_cli is None or kex_srv is None:
        con.completa = False
        con.notas.append("Falta el KEXINIT del cliente o del servidor: no se puede saber qué se negoció.")
        return con

    def neg(campo: str) -> str | None:
        return negociar(_lista(kex_cli, campo), _lista(kex_srv, campo))

    kex = negociar([a for a in _lista(kex_cli, "ssh.kex_algorithms") if not a.startswith(PSEUDO_KEX)],
                   [a for a in _lista(kex_srv, "ssh.kex_algorithms") if not a.startswith(PSEUDO_KEX)])
    clave_host = neg("ssh.server_host_key_algorithms")
    cifrados = [neg("ssh.encryption_algorithms_client_to_server"), neg("ssh.encryption_algorithms_server_to_client")]
    macs = [neg("ssh.mac_algorithms_client_to_server"), neg("ssh.mac_algorithms_server_to_client")]

    sin_acuerdo = [n for n, v in (("intercambio de claves", kex), ("clave de host", clave_host),
                                  ("cifrado", cifrados[0]), ("cifrado", cifrados[1])) if v is None]
    if sin_acuerdo:
        con.completa = False
        con.notas.append("No hay algoritmo común para: " + ", ".join(dict.fromkeys(sin_acuerdo))
                         + ". La conexión no puede establecerse.")

    if kex:
        con.negociado["kex"] = [kex]
    if clave_host:
        con.negociado["clave_host"] = [clave_host]
    con.negociado["cifrado"] = list(dict.fromkeys(c for c in cifrados if c))

    # El MAC solo cuenta en los sentidos cuyo cifrado no es AEAD
    macs_usados = [m for c, m in zip(cifrados, macs) if c and c not in AEAD and m]
    con.negociado["mac"] = list(dict.fromkeys(macs_usados))
    if cifrados and all(c in AEAD for c in cifrados if c) and any(cifrados):
        con.notas.append("Cifrado AEAD: el MAC va integrado en el cifrado y no se evalúa por separado.")

    p_gex = next((p for p in paquetes if p.get("ssh.dh_gex.p")), None)
    if p_gex is not None:
        try:
            con.atributos["modulo_dh_bits"] = int(_primero(p_gex, "ssh.dh_gex.p").replace(":", ""), 16).bit_length()
        except ValueError:
            con.notas.append("No se ha podido leer el módulo del grupo Diffie-Hellman.")
    return con


def extraer(pcap: str, tshark: str | None = None) -> list[Conexion]:
    return conexiones_desde_paquetes(leer_paquetes(pcap, FILTRO, CAMPOS, tshark))
