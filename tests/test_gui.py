"""Prueba básica de la interfaz gráfica: se construye la ventana y se muestran resultados."""
from __future__ import annotations

import sys
import unittest
from datetime import date

from auditor807.auditoria import Auditoria
from auditor807.evaluador import evaluar
from auditor807.extractores.ssh import conexiones_desde_paquetes
from auditor807.perfiles import cargar_perfil
from tests.test_ssh import PERFIL_SSH, flujo
from tests.test_tls import PERFIL_TLS

try:
    import tkinter as tk
    _raiz_prueba = tk.Tk()
    _raiz_prueba.destroy()
    HAY_PANTALLA = True
except Exception:  # sin entorno gráfico (p. ej. un servidor de CI)
    HAY_PANTALLA = False


@unittest.skipUnless(HAY_PANTALLA, "no hay entorno gráfico")
class PruebaInterfaz(unittest.TestCase):
    def setUp(self):
        from auditor807.gui import Aplicacion
        self.raiz = tk.Tk()
        self.raiz.withdraw()
        self.app = Aplicacion(self.raiz)

    def tearDown(self):
        self.raiz.destroy()

    def test_muestra_resultados(self):
        perfil = cargar_perfil(PERFIL_SSH)
        conexiones = conexiones_desde_paquetes(flujo(cif="aes128-ctr", mac="hmac-sha1"))
        resultados = evaluar(conexiones, perfil, "MEDIA", date(2026, 12, 21))
        self.app.mostrar(Auditoria("prueba.pcap", "ssh", "MEDIA", date(2026, 12, 21), perfil, resultados, "texto"))
        self.raiz.update()
        self.assertIn("NO CONFORME", self.app.banda.cget("text"))
        self.assertEqual(len(self.app.tabla_conexiones.get_children()), 1)
        evaluados = [f for f in self.app.tabla_hallazgos.get_children()
                     if "INFORMATIVO" not in self.app.tabla_hallazgos.item(f, "tags")]
        self.assertEqual(len(evaluados), 5)
        self.assertEqual(str(self.app.boton_guardar.cget("state")), "normal")

    def test_conexion_sin_negociacion_se_explica(self):
        """Si el servidor no llega a responder, el detalle no queda vacío."""
        from auditor807.modelo import Conexion
        perfil = cargar_perfil(PERFIL_TLS)
        conexion = Conexion(id=0, protocolo="tls", cliente="10.0.0.1:50000", servidor="10.0.0.2:443",
                            ofrecido={"suite": ["0x1302", "0x0005"]}, completa=False,
                            notas=["No hay ServerHello: el handshake no se completó o no está en la captura."])
        resultados = evaluar([conexion], perfil, "MEDIA", date(2026, 12, 22))
        self.app.mostrar(Auditoria("fallido.pcap", "tls", "MEDIA", date(2026, 12, 22), perfil, resultados, "texto"))
        self.raiz.update()
        filas = [self.app.tabla_hallazgos.item(f, "values") for f in self.app.tabla_hallazgos.get_children()]
        self.assertEqual(filas[0][0], "INDETERMINADO")
        self.assertIn("ServerHello", filas[0][4])
        self.assertTrue(any(f[0] == "Informativo" and "0x0005" in f[2] for f in filas))

    def test_cambiar_protocolo_cambia_perfil(self):
        self.app.var_protocolo.set("SSH")
        self.app._actualizar_perfil()
        self.assertTrue(self.app.var_perfil.get().endswith("ssh.xml"))


@unittest.skipUnless(HAY_PANTALLA and sys.platform == "win32", "solo en Windows con entorno gráfico")
class PruebaIconoWindows(unittest.TestCase):
    """La barra de tareas de Windows usa el icono de la propia ventana (WM_GETICON)."""

    def test_la_ventana_tiene_icono_propio(self):
        import ctypes
        from ctypes import wintypes

        from auditor807.gui import Aplicacion

        user32 = ctypes.windll.user32
        user32.SendMessageW.restype = wintypes.LPARAM
        user32.SendMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        raiz = tk.Tk()
        try:
            Aplicacion(raiz)
            raiz.update()
            ventana = int(raiz.wm_frame(), 16)
            for tipo in (0, 1):  # ICON_SMALL, ICON_BIG
                self.assertNotEqual(user32.SendMessageW(ventana, 0x007F, tipo, 0), 0)
        finally:
            raiz.destroy()


if __name__ == "__main__":
    unittest.main()
