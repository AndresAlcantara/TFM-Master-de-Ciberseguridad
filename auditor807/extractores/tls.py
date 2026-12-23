"""Extracción de parámetros TLS a partir de los paquetes que devuelve tshark.

Se agrupan los mensajes de handshake por conexión TCP (tcp.stream):
- ClientHello: lo que ofrece el cliente (informativo).
- ServerHello: versión y cipher suite negociadas; en TLS 1.3, el grupo de
  la extensión key_share.
- ServerKeyExchange (TLS 1.2): curva y algoritmo de firma del servidor. Con
  DHE, el primo p, que se compara con los grupos estándar (grupos_dh).
- Certificate (TLS 1.2): clave pública del servidor y algoritmo de firma del
  certificado (x509). En TLS 1.3 el certificado va cifrado.

Todo lo que va cifrado (en TLS 1.3, desde EncryptedExtensions) no es
observable en una captura y no se evalúa.
"""
from __future__ import annotations

from .. import grupos_dh, x509
from ..modelo import Conexion
from ..perfiles import normalizar_valor
from ..tshark import Paquete, leer_paquetes

FILTRO = ("tls.handshake.type == 1 || tls.handshake.type == 2 || tls.handshake.type == 11"
          " || tls.handshake.type == 12")

CAMPOS = [
    "frame.number",
    "tcp.stream",
    "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
    "tcp.srcport", "tcp.dstport",
    "tls.handshake.type",
    "tls.handshake.version",
    "tls.handshake.ciphersuite",
    "tls.handshake.extensions.supported_version",
    "tls.handshake.extensions_supported_group",
    "tls.handshake.extensions_key_share_group",
    "tls.handshake.server_named_curve",
    "tls.handshake.sig_hash_alg",
    "tls.handshake.extensions_server_name",
    "tls.handshake.extension.type",
    "tls.handshake.certificate",
    "tls.handshake.p",
]

CLIENT_HELLO, SERVER_HELLO, CERTIFICATE, SERVER_KEY_EXCHANGE, CERTIFICATE_REQUEST = "1", "2", "11", "12", "13"


def _es_grease(valor: str) -> bool:
    """Valores GREASE (RFC 8701): 0x0A0A, 0x1A1A, ... se ignoran."""
    try:
        n = int(valor, 16)
    except ValueError:
        return False
    return (n & 0x0F0F) == 0x0A0A and (n >> 8) == (n & 0xFF)


def _valores(paquete: Paquete, campo: str) -> list[str]:
    salida = []
    for bruto in paquete.get(campo, []):
        for v in bruto.split(","):  # tshark puede agregar con comas
            v = v.strip()
            if not v:
                continue
            v = normalizar_valor(v)
            if not _es_grease(v) and v not in salida:
                salida.append(v)
    return salida


def _primero(paquete: Paquete, campo: str) -> str | None:
    valores = paquete.get(campo, [])
    return valores[0] if valores else None


def _extremo(paquete: Paquete, origen: bool) -> str:
    sufijo = "src" if origen else "dst"
    ip4 = _primero(paquete, f"ip.{sufijo}")
    ip6 = _primero(paquete, f"ipv6.{sufijo}")
    puerto = _primero(paquete, f"tcp.{sufijo}port") or "?"
    if ip4:
        return f"{ip4}:{puerto}"
    if ip6:
        return f"[{ip6}]:{puerto}"
    return f"?:{puerto}"


def conexiones_desde_paquetes(paquetes: list[Paquete]) -> list[Conexion]:
    flujos: dict[str, list[Paquete]] = {}
    for p in paquetes:
        flujo = _primero(p, "tcp.stream") or f"sin-flujo-{_primero(p, 'frame.number')}"
        flujos.setdefault(flujo, []).append(p)

    conexiones = []
    for flujo, lista in flujos.items():
        lista.sort(key=lambda p: int(_primero(p, "frame.number") or 0))
        conexiones.append(_analizar_flujo(flujo, lista))
    conexiones.sort(key=lambda c: int(c.id) if c.id.isdigit() else 0)
    return conexiones


def _analizar_flujo(flujo: str, paquetes: list[Paquete]) -> Conexion:
    client_hello = next((p for p in paquetes if CLIENT_HELLO in p.get("tls.handshake.type", [])), None)
    server_hellos = [p for p in paquetes if SERVER_HELLO in p.get("tls.handshake.type", [])]
    # Con HelloRetryRequest hay dos ServerHello; el válido es el último.
    server_hello = server_hellos[-1] if server_hellos else None

    if client_hello is not None:
        cliente, servidor = _extremo(client_hello, True), _extremo(client_hello, False)
    elif server_hello is not None:
        cliente, servidor = _extremo(server_hello, False), _extremo(server_hello, True)
    else:  # pragma: no cover - el filtro garantiza CH, SH o SKE
        cliente = servidor = "?"

    con = Conexion(id=flujo, protocolo="tls", cliente=cliente, servidor=servidor)

    if client_hello is not None:
        sni = _primero(client_hello, "tls.handshake.extensions_server_name")
        con.nombre_servidor = sni
        versiones = _valores(client_hello, "tls.handshake.extensions.supported_version") \
            or _valores(client_hello, "tls.handshake.version")
        con.ofrecido = {
            "version": versiones,
            "suite": _valores(client_hello, "tls.handshake.ciphersuite"),
            "grupo": _valores(client_hello, "tls.handshake.extensions_supported_group"),
            "firma": _valores(client_hello, "tls.handshake.sig_hash_alg"),
        }
    else:
        con.notas.append("No se ha observado el ClientHello (la captura empieza a mitad de la conexión).")

    if server_hello is None:
        con.completa = False
        con.notas.append("No hay ServerHello: el handshake no se completó o no está en la captura.")
        return con

    version = _valores(server_hello, "tls.handshake.extensions.supported_version") \
        or _valores(server_hello, "tls.handshake.version")[:1]
    suite = _valores(server_hello, "tls.handshake.ciphersuite")[:1]
    con.negociado["version"] = version
    con.negociado["suite"] = suite
    con.extensiones_servidor = _valores(server_hello, "tls.handshake.extension.type")

    if version == ["0x0304"]:
        con.notas.append(
            "En TLS 1.3 el certificado va cifrado: no se puede comprobar el tamaño de la clave del "
            "servidor. Para que la configuración sea R, la guía exige al menos RSA de 4096 bits o "
            "curva de 384 bits (apartado 4, condición b).")
        grupo = _valores(server_hello, "tls.handshake.extensions_key_share_group")[:1]
        if grupo:
            con.negociado["grupo"] = grupo
        else:
            con.negociado["grupo"] = []
            con.notas.append("TLS 1.3 sin key_share en el ServerHello (reanudación solo con PSK).")
    else:
        _analizar_server_key_exchange(con, paquetes, servidor)
        _analizar_certificado(con, paquetes, servidor)

    return con


def _analizar_certificado(con: Conexion, paquetes: list[Paquete], servidor: str) -> None:
    """TLS 1.2 y anteriores: el certificado del servidor viaja en claro."""
    mensaje = next(
        (p for p in paquetes
         if CERTIFICATE in p.get("tls.handshake.type", []) and _extremo(p, True) == servidor
         and p.get("tls.handshake.certificate")),
        None,
    )
    if mensaje is None:
        con.negociado["clave_certificado"] = []
        con.negociado["firma_certificado"] = []
        con.notas.append("Sin certificado del servidor en la captura (sesión reanudada): "
                         "su clave y su firma no aplican.")
        return
    # El primero de la cadena es el del propio servidor
    try:
        datos = x509.leer(bytes.fromhex(_primero(mensaje, "tls.handshake.certificate").replace(":", "")))
    except ValueError as exc:  # ErrorCertificado o hexadecimal no válido
        con.notas.append(f"No se ha podido interpretar el certificado del servidor: {exc}.")
        return
    con.negociado["clave_certificado"] = [datos.clave]
    con.negociado["firma_certificado"] = [datos.firma]
    if datos.bits is not None:
        con.atributos["bits_clave_certificado"] = datos.bits


def _analizar_server_key_exchange(con: Conexion, paquetes: list[Paquete], servidor: str) -> None:
    """TLS 1.2 y anteriores: el grupo y la firma van en el ServerKeyExchange."""
    ske = next(
        (p for p in paquetes
         if SERVER_KEY_EXCHANGE in p.get("tls.handshake.type", []) and _extremo(p, True) == servidor),
        None,
    )
    if ske is None:
        con.negociado["grupo"] = []
        con.negociado["firma"] = []
        con.notas.append(
            "Sin ServerKeyExchange: intercambio de clave RSA o sesión reanudada; "
            "grupo y firma no aplican."
        )
        return

    curva = _valores(ske, "tls.handshake.server_named_curve")[:1]
    primo = _primero(ske, "tls.handshake.p")
    if curva:
        con.negociado["grupo"] = curva
    elif primo:
        try:
            p = int(primo.replace(":", ""), 16)
        except ValueError:
            p = 0
        if p:
            valor, nombre = grupos_dh.identificar(p)
            con.negociado["grupo"] = [valor]
            con.atributos["bits_grupo"] = p.bit_length()
            con.notas.append(f"DHE: el servidor envía el primo de {nombre}.")
        else:
            con.notas.append("No se ha podido leer el primo DHE del ServerKeyExchange.")
    else:
        con.notas.append(
            "ServerKeyExchange con DHE de parámetros explícitos: el grupo no se puede "
            "identificar por su código."
        )

    tipos = ske.get("tls.handshake.type", [])
    firmas = _valores(ske, "tls.handshake.sig_hash_alg")
    if CERTIFICATE_REQUEST in tipos and len(firmas) > 1:
        con.notas.append("No se puede separar la firma del ServerKeyExchange de la del CertificateRequest.")
    elif firmas:
        con.negociado["firma"] = firmas[:1]


def extraer(pcap: str, tshark: str | None = None) -> list[Conexion]:
    paquetes = leer_paquetes(pcap, FILTRO, CAMPOS, tshark)
    return conexiones_desde_paquetes(paquetes)
