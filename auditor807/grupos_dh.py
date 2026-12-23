"""Reconocimiento de grupos Diffie-Hellman estándar por su número primo.

En TLS 1.2 con DHE el servidor no envía el nombre del grupo, sino el primo p
en claro (ServerKeyExchange). Para saber si es uno de los grupos de la guía
(ffdhe3072 o ffdhe4096, Tabla 4-3) se compara con los primos publicados.

Los primos no se copian: se calculan con la fórmula de cada RFC, que los define
a partir de los dígitos de e (RFC 7919) o de pi (RFC 3526):

    p = 2^b - 2^(b-64) + 2^64 * (floor(2^(b-130) * K) + X) - 1

Las pruebas comprueban que el resultado coincide con los grupos de OpenSSL.
"""
from __future__ import annotations

from functools import lru_cache

# RFC 7919 (constante e). Código IANA del grupo con nombre -> (bits, X)
_FFDHE = {
    "0x0100": ("ffdhe2048", 2048, 560316),
    "0x0101": ("ffdhe3072", 3072, 2625351),
    "0x0102": ("ffdhe4096", 4096, 5736041),
    "0x0103": ("ffdhe6144", 6144, 15705020),
    "0x0104": ("ffdhe8192", 8192, 10965728),
}
# RFC 3526 (constante pi). Grupos MODP de IKE: no figuran en la Tabla 4-3 de TLS 1.2.
_MODP = {1536: 741804, 2048: 124476, 3072: 1690314, 4096: 240904, 6144: 929484, 8192: 4743158}


def _e_escalado(bits: int) -> int:
    """floor(2^bits * e), con la serie de 1/k!."""
    total, termino, k = 0, 1 << (bits + 64), 0
    while termino:
        total += termino
        k += 1
        termino //= k
    return total >> 64


def _pi_escalado(bits: int) -> int:
    """floor(2^bits * pi), con la fórmula de Machin."""
    uno = 1 << (bits + 64)

    def arcotangente_inversa(x: int) -> int:
        suma, termino, n, signo = 0, uno // x, 1, 1
        while termino:
            suma += signo * (termino // n)
            termino //= x * x
            n += 2
            signo = -signo
        return suma

    return (4 * (4 * arcotangente_inversa(5) - arcotangente_inversa(239))) >> 64


def _primo(bits: int, constante: int, x: int) -> int:
    return 2**bits - 2**(bits - 64) + 2**64 * (constante + x) - 1


@lru_cache(maxsize=None)
def primos_conocidos() -> dict[int, tuple[str, str]]:
    """primo -> (valor para el perfil, nombre legible)."""
    tabla: dict[int, tuple[str, str]] = {}
    for codigo, (nombre, bits, x) in _FFDHE.items():
        tabla[_primo(bits, _e_escalado(bits - 130), x)] = (codigo, nombre)
    for bits, x in _MODP.items():
        nombre = f"MODP {bits} (RFC 3526)"
        tabla[_primo(bits, _pi_escalado(bits - 130), x)] = (nombre, nombre)
    return tabla


def identificar(primo: int) -> tuple[str, str]:
    """Devuelve (valor, nombre) del grupo. Si no es estándar, el valor indica su tamaño."""
    conocido = primos_conocidos().get(primo)
    if conocido:
        return conocido
    nombre = f"grupo DH no estándar de {primo.bit_length()} bits"
    return nombre, nombre
