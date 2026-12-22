"""Pruebas del icono de la aplicación y del acceso directo de Windows.

No necesitan Windows: comprueban el contenido del .ico y la orden que se le pasa
a PowerShell, sin ejecutarla.
"""
from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ / "herramientas"))

import crear_acceso_directo  # noqa: E402
import png_a_ico  # noqa: E402

RECURSOS = RAIZ / "recursos"


def entradas_ico(datos: bytes) -> list[tuple[int, int, int]]:
    """(lado, tamaño, desplazamiento) de cada imagen del .ico."""
    reservado, tipo, n = struct.unpack("<HHH", datos[:6])
    assert (reservado, tipo) == (0, 1)
    salida = []
    for i in range(n):
        ancho, _, _, _, _, _, tam, desp = struct.unpack("<BBBBHHII", datos[6 + 16 * i: 22 + 16 * i])
        salida.append((ancho or 256, tam, desp))
    return salida


class PruebaIcono(unittest.TestCase):
    def test_existen_los_iconos(self):
        for nombre in ("icono.png", "icono.ico", "icono.icns"):
            self.assertTrue((RECURSOS / nombre).is_file(), nombre)

    def test_ico_tiene_los_tamanos_de_windows(self):
        datos = (RECURSOS / "icono.ico").read_bytes()
        entradas = entradas_ico(datos)
        self.assertEqual([e[0] for e in entradas], [16, 24, 32, 48, 64, 128, 256])
        for lado, tam, desp in entradas:
            imagen = datos[desp:desp + tam]
            self.assertEqual(png_a_ico.tamano_png(imagen), (lado, lado))

    def test_empaquetar_rechaza_imagenes_no_cuadradas(self):
        png = png_a_ico.FIRMA_PNG + struct.pack(">I", 13) + b"IHDR" + struct.pack(">II", 32, 16)
        with self.assertRaises(ValueError):
            png_a_ico.empaquetar([png])


class PruebaAccesoDirecto(unittest.TestCase):
    def test_rutas_del_acceso_directo(self):
        orden, entorno = crear_acceso_directo.preparar(menu_inicio=False, python=Path("C:/Py/python.exe"))
        self.assertEqual(orden[0], "powershell")
        self.assertEqual(entorno["AUD_CARPETAS"], "Desktop")
        self.assertEqual(Path(entorno["AUD_LANZADOR"]), RAIZ / "Auditor807.pyw")
        self.assertEqual(Path(entorno["AUD_ICONO"]), RECURSOS / "icono.ico")
        # Las rutas no van dentro del script: así no hay que escapar comillas ni espacios
        self.assertNotIn(str(RAIZ), orden[-1])

    def test_menu_inicio(self):
        _, entorno = crear_acceso_directo.preparar(menu_inicio=True, python=Path("C:/Py/python.exe"))
        self.assertEqual(entorno["AUD_CARPETAS"], "Desktop|Programs")

    def test_fuera_de_windows_no_hace_nada(self):
        if sys.platform == "win32":
            self.skipTest("solo fuera de Windows")
        self.assertEqual(crear_acceso_directo.main([]), 2)


if __name__ == "__main__":
    unittest.main()
