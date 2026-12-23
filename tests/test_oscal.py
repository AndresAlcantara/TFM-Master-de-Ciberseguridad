"""Pruebas de la salida en OSCAL Assessment Results."""
from __future__ import annotations

import json
import re
import tempfile
import unittest
from datetime import date
from pathlib import Path

from auditor807.evaluador import evaluar, evaluar_conexion
from auditor807.extractores.tls import conexiones_desde_paquetes
from auditor807.informe import sha256_fichero
from auditor807.modelo import Conexion
from auditor807.oscal import NS, OSCAL_VERSION, generar_oscal
from auditor807.perfiles import cargar_perfil
from tests.test_tls import PERFIL_TLS, flujo_tls12

FECHA = date(2026, 12, 21)
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[45][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
FECHA_HORA = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(Z|[+-]\d{2}:\d{2})$")
# Tipo string de OSCAL: sin espacios en los extremos ni saltos de línea
CADENA = re.compile(r"^\S(.*\S)?$")


def _cadenas(objeto, ruta=""):
    if isinstance(objeto, dict):
        for k, v in objeto.items():
            yield from _cadenas(v, f"{ruta}/{k}")
    elif isinstance(objeto, list):
        for i, v in enumerate(objeto):
            yield from _cadenas(v, f"{ruta}/{i}")
    elif isinstance(objeto, str):
        yield ruta, objeto


class PruebaOscal(unittest.TestCase):
    def setUp(self):
        self.perfil = cargar_perfil(PERFIL_TLS)
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            f.write(b"captura de prueba")
        self.pcap = f.name
        self.addCleanup(Path(f.name).unlink)

    def _generar(self, resultados):
        texto = generar_oscal(resultados, self.perfil, self.pcap, "tls", "MEDIA", FECHA)
        return json.loads(texto)["assessment-results"]

    def _tls12(self, suite="0x0035", sni="servidor.test"):
        paquetes = flujo_tls12(suite=suite)
        paquetes[0]["tls.handshake.extensions_server_name"] = [sni]
        return evaluar(conexiones_desde_paquetes(paquetes), self.perfil, "MEDIA", FECHA)

    def test_campos_obligatorios(self):
        ar = self._generar(self._tls12())
        for campo in ("uuid", "metadata", "import-ap", "results"):
            self.assertIn(campo, ar)
        for campo in ("title", "last-modified", "version", "oscal-version"):
            self.assertIn(campo, ar["metadata"])
        self.assertEqual(ar["metadata"]["oscal-version"], OSCAL_VERSION)
        r = ar["results"][0]
        for campo in ("uuid", "title", "description", "start", "reviewed-controls"):
            self.assertIn(campo, r)
        self.assertTrue(r["reviewed-controls"]["control-selections"])
        for o in r["observations"]:
            for campo in ("uuid", "description", "methods", "collected"):
                self.assertIn(campo, o)
        for h in r["findings"]:
            for campo in ("uuid", "title", "description", "target"):
                self.assertIn(campo, h)
            self.assertIn(h["target"]["status"]["state"], ("satisfied", "not-satisfied"))

    def test_formatos(self):
        ar = self._generar(self._tls12())
        for ruta, valor in _cadenas(ar):
            self.assertRegex(valor, CADENA, ruta)
            if ruta.endswith("uuid"):
                self.assertRegex(valor, UUID, ruta)
            if ruta.endswith(("/start", "/end", "/collected", "/last-modified")):
                self.assertRegex(valor, FECHA_HORA, ruta)
        props = [p for ruta, p in _todas_props(ar)]
        self.assertTrue(props)
        for p in props:
            self.assertEqual(p["ns"], NS)
            self.assertRegex(p["name"], r"^[A-Za-z_][A-Za-z0-9._-]*$")

    def test_veredictos(self):
        ar = self._generar(self._tls12(suite="0x0035"))
        hallazgos = {h["target"]["target-id"]: h for h in ar["results"][0]["findings"]}
        suite = hallazgos["tls-suite"]
        self.assertEqual(suite["target"]["status"], {"state": "not-satisfied", "reason": "fail"})
        self.assertEqual(_prop(suite, "veredicto"), "no-conforme")
        version = hallazgos["tls-version"]
        self.assertEqual(version["target"]["status"]["state"], "satisfied")
        self.assertEqual(_prop(version, "veredicto"), "conforme-con-aviso")
        self.assertEqual(_prop(ar["results"][0], "resultado-global"), "no-conforme")

    def test_referencias_internas(self):
        ar = self._generar(self._tls12())
        r = ar["results"][0]
        inventario = {i["uuid"] for i in r["local-definitions"]["inventory-items"]}
        observaciones = {o["uuid"] for o in r["observations"]}
        recursos = {x["uuid"]: x for x in ar["back-matter"]["resources"]}
        for o in r["observations"]:
            for s in o["subjects"]:
                self.assertIn(s["subject-uuid"], inventario)
            for e in o["relevant-evidence"]:
                self.assertIn(e["href"].lstrip("#"), recursos)
        for h in r["findings"]:
            for rel in h["related-observations"]:
                self.assertIn(rel["observation-uuid"], observaciones)
        self.assertIn(ar["import-ap"]["href"].lstrip("#"), recursos)

    def test_evidencia_con_resumen(self):
        ar = self._generar(self._tls12())
        hashes = [h["value"] for x in ar["back-matter"]["resources"]
                  for l in x["rlinks"] for h in l["hashes"]]
        self.assertIn(sha256_fichero(self.pcap), hashes)
        self.assertIn(sha256_fichero(PERFIL_TLS), hashes)

    def test_datos_de_la_captura_saneados(self):
        ar = self._generar(self._tls12(sni="malo\r\n  "))
        inventario = ar["results"][0]["local-definitions"]["inventory-items"][0]
        self.assertEqual(_prop(inventario, "nombre-servidor"), "malo\\x0d\\x0a")

    def test_un_finding_por_parametro(self):
        resultados = self._tls12()
        ar = self._generar(resultados)
        self.assertEqual(len(ar["results"][0]["findings"]), len(resultados[0].hallazgos))

    def test_negociacion_incompleta(self):
        c = Conexion("0", "tls", "10.0.0.1:50000", "10.0.0.2:443", completa=False)
        ar = self._generar([evaluar_conexion(c, self.perfil, "MEDIA", FECHA)])
        [h] = ar["results"][0]["findings"]
        self.assertEqual(h["target"]["target-id"], "tls-negociacion")
        self.assertEqual(h["target"]["status"], {"state": "not-satisfied", "reason": "other"})
        self.assertEqual(_prop(h, "veredicto"), "indeterminado")

    def test_sin_trafico(self):
        ar = self._generar([])
        r = ar["results"][0]
        # OSCAL no admite listas vacías: se omiten
        for campo in ("observations", "findings", "local-definitions"):
            self.assertNotIn(campo, r)
        self.assertEqual(_prop(r, "resultado-global"), "indeterminado")


def _todas_props(objeto, ruta=""):
    if isinstance(objeto, dict):
        for k, v in objeto.items():
            if k == "props":
                for p in v:
                    yield ruta, p
            else:
                yield from _todas_props(v, f"{ruta}/{k}")
    elif isinstance(objeto, list):
        for i, v in enumerate(objeto):
            yield from _todas_props(v, f"{ruta}/{i}")


def _prop(objeto, nombre):
    return next(p["value"] for p in objeto.get("props", []) if p["name"] == nombre)


if __name__ == "__main__":
    unittest.main()
