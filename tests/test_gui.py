"""Prueba básica de la interfaz gráfica: se construye la ventana y se muestran resultados."""
from __future__ import annotations

import unittest
from datetime import date

from auditor807.auditoria import Auditoria
from auditor807.evaluador import evaluar
from auditor807.extractores.ssh import conexiones_desde_paquetes
from auditor807.perfiles import cargar_perfil
from tests.test_ssh import PERFIL_SSH, flujo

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
        self.assertEqual(len(self.app.tabla_hallazgos.get_children()), 5)
        self.assertEqual(str(self.app.boton_guardar.cget("state")), "normal")

    def test_cambiar_protocolo_cambia_perfil(self):
        self.app.var_protocolo.set("SSH")
        self.app._actualizar_perfil()
        self.assertTrue(self.app.var_perfil.get().endswith("ssh.xml"))


if __name__ == "__main__":
    unittest.main()
