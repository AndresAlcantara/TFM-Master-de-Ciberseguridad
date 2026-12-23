"""Lectura mínima de certificados X.509 (DER) para la auditoría.

Solo se extrae lo que evalúa la guía:
- el tipo de la clave pública del servidor y su tamaño (o la curva elíptica);
- el algoritmo con el que está firmado el certificado.

El certificado sale de la captura, así que es un dato no confiable: se
comprueban los límites de cada elemento DER y cualquier incoherencia hace que
el certificado se considere no legible (ErrorCertificado). No se valida la
cadena ni la firma: eso no forma parte de los requisitos de la CCN-STIC-807.
"""
from __future__ import annotations

from dataclasses import dataclass

TAMANO_MAXIMO = 64 * 1024  # un certificado real ocupa unos pocos KB

SECUENCIA, ENTERO, CADENA_BITS, OID, VERSION = 0x30, 0x02, 0x03, 0x06, 0xA0

OID_RSA = "1.2.840.113549.1.1.1"
OID_RSA_PSS = "1.2.840.113549.1.1.10"
OID_EC = "1.2.840.10045.2.1"
OID_DSA = "1.2.840.10040.4.1"
OID_ED25519 = "1.3.101.112"
OID_ED448 = "1.3.101.113"


class ErrorCertificado(ValueError):
    """El certificado no se ha podido interpretar."""


@dataclass(frozen=True)
class DatosCertificado:
    clave: str            # "rsa", "dsa", "ed25519", "ed448", "ec:<OID de la curva>" u OID
    bits: int | None      # tamaño del módulo (RSA) o del primo p (DSA); None si no aplica
    firma: str            # OID del algoritmo de firma del certificado


def _elemento(datos: bytes, pos: int, fin: int) -> tuple[int, int, int]:
    """Lee la cabecera DER en `pos`. Devuelve (etiqueta, inicio del contenido, final)."""
    if pos + 2 > fin:
        raise ErrorCertificado("elemento DER truncado")
    etiqueta = datos[pos]
    if etiqueta & 0x1F == 0x1F:
        raise ErrorCertificado("etiqueta DER de varios bytes no admitida")
    primero = datos[pos + 1]
    pos += 2
    if primero < 0x80:
        longitud = primero
    else:
        n = primero & 0x7F
        if n == 0 or n > 4 or pos + n > fin:
            raise ErrorCertificado("longitud DER no válida")
        longitud = int.from_bytes(datos[pos:pos + n], "big")
        pos += n
    if pos + longitud > fin:
        raise ErrorCertificado("elemento DER más largo que su contenedor")
    return etiqueta, pos, pos + longitud


def _hijos(datos: bytes, inicio: int, fin: int) -> list[tuple[int, int, int]]:
    hijos = []
    pos = inicio
    while pos < fin:
        elem = _elemento(datos, pos, fin)
        hijos.append(elem)
        pos = elem[2]
        if len(hijos) > 64:
            raise ErrorCertificado("demasiados elementos DER")
    return hijos


def _esperar(elem: tuple[int, int, int], etiqueta: int, que: str) -> tuple[int, int, int]:
    if elem[0] != etiqueta:
        raise ErrorCertificado(f"se esperaba {que}")
    return elem


def _oid(contenido: bytes) -> str:
    if not contenido or contenido[-1] & 0x80:
        raise ErrorCertificado("OID mal formado")
    numeros, actual = [], 0
    for b in contenido:
        actual = (actual << 7) | (b & 0x7F)
        if not b & 0x80:
            numeros.append(actual)
            actual = 0
    primero = min(numeros[0] // 40, 2)
    return ".".join(str(n) for n in [primero, numeros[0] - 40 * primero, *numeros[1:]])


def _bits_entero(contenido: bytes) -> int:
    return int.from_bytes(contenido, "big").bit_length()


def _algoritmo(datos: bytes, elem: tuple[int, int, int]) -> tuple[str, tuple[int, int, int] | None]:
    """AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY OPTIONAL }"""
    hijos = _hijos(datos, elem[1], elem[2])
    if not hijos:
        raise ErrorCertificado("AlgorithmIdentifier vacío")
    oid = _esperar(hijos[0], OID, "un OID")
    return _oid(datos[oid[1]:oid[2]]), (hijos[1] if len(hijos) > 1 else None)


def _clave_publica(datos: bytes, spki: tuple[int, int, int]) -> tuple[str, int | None]:
    """SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }"""
    hijos = _hijos(datos, spki[1], spki[2])
    if len(hijos) != 2:
        raise ErrorCertificado("SubjectPublicKeyInfo mal formado")
    algoritmo, parametros = _algoritmo(datos, _esperar(hijos[0], SECUENCIA, "el algoritmo de la clave"))
    bits_clave = _esperar(hijos[1], CADENA_BITS, "la clave pública")

    if algoritmo in (OID_RSA, OID_RSA_PSS):
        # El BIT STRING contiene RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
        clave = _esperar(_elemento(datos, bits_clave[1] + 1, bits_clave[2]), SECUENCIA, "RSAPublicKey")
        partes = _hijos(datos, clave[1], clave[2])
        if len(partes) != 2:
            raise ErrorCertificado("RSAPublicKey mal formado")
        modulo = _esperar(partes[0], ENTERO, "el módulo RSA")
        return "rsa", _bits_entero(datos[modulo[1]:modulo[2]])
    if algoritmo == OID_EC:
        if parametros is None or parametros[0] != OID:
            return "ec:explicita", None  # curva con parámetros explícitos: no es una curva con nombre
        return f"ec:{_oid(datos[parametros[1]:parametros[2]])}", None
    if algoritmo == OID_DSA:
        if parametros is None or parametros[0] != SECUENCIA:
            return "dsa", None
        p = _esperar(_hijos(datos, parametros[1], parametros[2])[0], ENTERO, "el primo p de DSA")
        return "dsa", _bits_entero(datos[p[1]:p[2]])
    if algoritmo == OID_ED25519:
        return "ed25519", None
    if algoritmo == OID_ED448:
        return "ed448", None
    return algoritmo, None


def leer(der: bytes) -> DatosCertificado:
    """Extrae la clave pública y el algoritmo de firma de un certificado DER."""
    if not der or len(der) > TAMANO_MAXIMO:
        raise ErrorCertificado("tamaño de certificado no válido")
    certificado = _esperar(_elemento(der, 0, len(der)), SECUENCIA, "un certificado")
    partes = _hijos(der, certificado[1], certificado[2])
    if len(partes) != 3:
        raise ErrorCertificado("el certificado debe tener tres partes")
    tbs = _esperar(partes[0], SECUENCIA, "tbsCertificate")
    firma, _ = _algoritmo(der, _esperar(partes[1], SECUENCIA, "signatureAlgorithm"))

    campos = _hijos(der, tbs[1], tbs[2])
    desplazamiento = 1 if campos and campos[0][0] == VERSION else 0
    # serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
    if len(campos) < desplazamiento + 6:
        raise ErrorCertificado("tbsCertificate incompleto")
    spki = _esperar(campos[desplazamiento + 5], SECUENCIA, "subjectPublicKeyInfo")
    clave, bits = _clave_publica(der, spki)
    return DatosCertificado(clave=clave, bits=bits, firma=firma)
