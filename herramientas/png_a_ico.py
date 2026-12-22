"""Empaqueta varias imágenes PNG cuadradas en un único icono .ico de Windows.

Cada imagen se guarda tal cual dentro del .ico (formato admitido desde Windows Vista),
así que no hace falta ninguna librería externa. Ejemplo:

    python herramientas/png_a_ico.py recursos/icono.ico icono_16.png icono_32.png ... icono_256.png

Las imágenes de cada tamaño se pueden sacar de recursos/icono_1024.png con cualquier
editor (en macOS: sips -z 32 32 icono_1024.png --out icono_32.png).
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

FIRMA_PNG = b"\x89PNG\r\n\x1a\n"


def tamano_png(datos: bytes) -> tuple[int, int]:
    if datos[:8] != FIRMA_PNG or datos[12:16] != b"IHDR":
        raise ValueError("no es un PNG válido")
    return struct.unpack(">II", datos[16:24])


def empaquetar(pngs: list[bytes]) -> bytes:
    """Devuelve el contenido de un .ico con las imágenes PNG dadas (de menor a mayor)."""
    imagenes = sorted(((tamano_png(d), d) for d in pngs), key=lambda x: x[0][0])
    cabecera = struct.pack("<HHH", 0, 1, len(imagenes))  # reservado, tipo 1 = icono, número
    desplazamiento = 6 + 16 * len(imagenes)
    directorio, cuerpo = b"", b""
    for (ancho, alto), datos in imagenes:
        if ancho != alto or not 1 <= ancho <= 256:
            raise ValueError(f"tamaño no admitido en un .ico: {ancho}x{alto}")
        directorio += struct.pack(
            "<BBBBHHII",
            ancho % 256, alto % 256,  # 256 se escribe como 0
            0, 0,                     # sin paleta, reservado
            1, 32,                    # planos, bits por píxel
            len(datos), desplazamiento,
        )
        cuerpo += datos
        desplazamiento += len(datos)
    return cabecera + directorio + cuerpo


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    destino, *origenes = argv
    Path(destino).write_bytes(empaquetar([Path(p).read_bytes() for p in origenes]))
    print(f"Icono creado: {destino} ({len(origenes)} tamaños)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
