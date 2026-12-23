"""Pruebas del flujo TLS: perfil, extracción, evaluación e informe.

Las pruebas unitarias usan paquetes con el mismo formato que devuelve
`tshark -T json -e ...`, así que no necesitan tshark. La prueba de extremo a
extremo (clase PruebaExtremoAExtremo) solo se ejecuta si tshark está instalado.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from datetime import date
from pathlib import Path

from auditor807 import informe
from auditor807.evaluador import evaluar, evaluar_conexion, ofrecidos_no_autorizados
from auditor807.extractores.tls import conexiones_desde_paquetes
from auditor807.modelo import Conexion, Veredicto
from auditor807.perfiles import ErrorPerfil, cargar_perfil, normalizar_valor
from auditor807.tshark import ErrorTshark, interpretar_json, localizar_tshark

RAIZ = Path(__file__).resolve().parent.parent
PERFIL_TLS = RAIZ / "perfiles" / "tls.xml"
CAPTURAS = RAIZ / "capturas" / "tls"
ANTES_LIMITE = date(2026, 12, 21)
DESPUES_LIMITE = date(2028, 1, 1)


def paquete(frame, stream, src, dst, **campos):
    p = {
        "frame.number": [str(frame)], "tcp.stream": [str(stream)],
        "ip.src": [src[0]], "ip.dst": [dst[0]],
        "tcp.srcport": [str(src[1])], "tcp.dstport": [str(dst[1])],
    }
    for k, v in campos.items():
        p[k.replace("__", ".")] = v if isinstance(v, list) else [v]
    return p


CLI, SRV = ("10.0.0.1", 50000), ("10.0.0.2", 443)


def flujo_tls13(grupo="0x11ec", suite="0x1302", stream=0):
    return [
        paquete(4, stream, CLI, SRV, **{
            "tls.handshake.type": ["1"], "tls.handshake.version": "0x0303",
            "tls.handshake.extensions.supported_version": ["0x2a2a", "0x0304", "0x0303"],
            "tls.handshake.ciphersuite": ["0x1a1a", "0x1302", "0x1303", "0x1301", "0xc02f", "0x0035"],
            "tls.handshake.extensions_supported_group": ["0x11ec", "0x001d", "0x0017"],
            "tls.handshake.extensions_server_name": "servidor.test",
        }),
        paquete(5, stream, SRV, CLI, **{
            "tls.handshake.type": ["2"], "tls.handshake.version": "0x0303",
            "tls.handshake.extensions.supported_version": "0x0304",
            "tls.handshake.ciphersuite": suite,
            "tls.handshake.extensions_key_share_group": grupo,
            "tls.handshake.extension.type": ["51", "43"],
        }),
    ]


def flujo_tls12(suite="0xc02b", curva="0x0017", firma="0x0403", extensiones=("65281", "11"), stream=1):
    servidor = {
        "tls.handshake.type": ["2", "11", "12", "14"], "tls.handshake.version": "0x0303",
        "tls.handshake.ciphersuite": suite, "tls.handshake.extension.type": list(extensiones),
    }
    if curva:
        servidor["tls.handshake.server_named_curve"] = curva
    if firma:
        servidor["tls.handshake.sig_hash_alg"] = firma
    return [
        paquete(10, stream, CLI, SRV, **{
            "tls.handshake.type": ["1"], "tls.handshake.version": "0x0303",
            "tls.handshake.ciphersuite": [suite], "tls.handshake.extensions_supported_group": ["0x0017"],
        }),
        paquete(11, stream, SRV, CLI, **servidor),
    ]


class PruebaPerfil(unittest.TestCase):
    def test_carga_perfil_tls(self):
        perfil = cargar_perfil(PERFIL_TLS)
        self.assertEqual(perfil.protocolo, "tls")
        self.assertEqual(perfil.fecha_limite_alta, date(2027, 12, 31))
        self.assertEqual(perfil.parametros["version"].mecanismos["0x0304"].categoria, "R")
        self.assertEqual(len(perfil.ambitos), 2)

    def test_normalizar(self):
        self.assertEqual(normalizar_valor("0x1302"), "0x1302")
        self.assertEqual(normalizar_valor("0x00001302"), "0x1302")
        self.assertEqual(normalizar_valor("0xc02b"), "0xC02B")
        self.assertEqual(normalizar_valor("22"), "0x0016")
        self.assertEqual(normalizar_valor(" curve25519-sha256 "), "curve25519-sha256")

    def _perfil_temporal(self, contenido: str):
        tmp = tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False, encoding="utf-8")
        tmp.write(contenido)
        tmp.close()
        self.addCleanup(Path(tmp.name).unlink)
        return tmp.name

    def test_rechaza_xxe(self):
        ruta = self._perfil_temporal(
            '<?xml version="1.0"?><!DOCTYPE p [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
            '<perfil xmlns="urn:tfm:ccn-stic-807:perfil:0.1">&x;</perfil>')
        with self.assertRaises(ErrorPerfil):
            cargar_perfil(ruta)

    def test_rechaza_categoria_desconocida(self):
        ruta = self._perfil_temporal(
            '<perfil xmlns="urn:tfm:ccn-stic-807:perfil:0.1" protocolo="tls" version-perfil="1" '
            'guia="g" edicion-guia="e"><parametro id="version" nombre="v">'
            '<mecanismo valor="0x0304" nombre="TLS 1.3" categoria="X"/></parametro></perfil>')
        with self.assertRaises(ErrorPerfil):
            cargar_perfil(ruta)

    def test_rechaza_raiz_incorrecta(self):
        ruta = self._perfil_temporal("<otro/>")
        with self.assertRaises(ErrorPerfil):
            cargar_perfil(ruta)


class PruebaExtractorTLS(unittest.TestCase):
    def test_tls13(self):
        [c] = conexiones_desde_paquetes(flujo_tls13())
        self.assertEqual(c.cliente, "10.0.0.1:50000")
        self.assertEqual(c.servidor, "10.0.0.2:443")
        self.assertEqual(c.nombre_servidor, "servidor.test")
        self.assertEqual(c.negociado, {"version": ["0x0304"], "suite": ["0x1302"], "grupo": ["0x11EC"]})
        self.assertNotIn("0x2A2A", c.ofrecido["version"])  # GREASE descartado
        self.assertNotIn("0x1A1A", c.ofrecido["suite"])
        self.assertTrue(c.completa)

    def test_tls12_con_server_key_exchange(self):
        [c] = conexiones_desde_paquetes(flujo_tls12())
        self.assertEqual(c.negociado["version"], ["0x0303"])
        self.assertEqual(c.negociado["suite"], ["0xC02B"])
        self.assertEqual(c.negociado["grupo"], ["0x0017"])
        self.assertEqual(c.negociado["firma"], ["0x0403"])

    def test_tls12_rsa_sin_server_key_exchange(self):
        paquetes = flujo_tls12(suite="0x009c", curva=None, firma=None)
        paquetes[1]["tls.handshake.type"] = ["2", "11", "14"]
        [c] = conexiones_desde_paquetes(paquetes)
        self.assertEqual(c.negociado["grupo"], [])
        self.assertEqual(c.negociado["firma"], [])

    def test_solo_client_hello(self):
        [c] = conexiones_desde_paquetes(flujo_tls13()[:1])
        self.assertFalse(c.completa)
        self.assertEqual(c.negociado, {})

    def test_hello_retry_request_usa_ultimo_server_hello(self):
        paquetes = flujo_tls13(grupo="0x0017")
        segundo = dict(paquetes[1])
        segundo["frame.number"] = ["7"]
        segundo["tls.handshake.extensions_key_share_group"] = ["0x11ed"]
        [c] = conexiones_desde_paquetes(paquetes + [segundo])
        self.assertEqual(c.negociado["grupo"], ["0x11ED"])

    def test_varias_conexiones(self):
        conexiones = conexiones_desde_paquetes(flujo_tls13(stream=0) + flujo_tls12(stream=1))
        self.assertEqual([c.id for c in conexiones], ["0", "1"])

    def test_interpretar_json_tshark(self):
        salida = json.dumps([{"_source": {"layers": {"tcp.stream": ["3"], "tls.handshake.type": ["1"]}}}])
        self.assertEqual(interpretar_json(salida), [{"tcp.stream": ["3"], "tls.handshake.type": ["1"]}])
        self.assertEqual(interpretar_json(""), [])
        with self.assertRaises(ErrorTshark):
            interpretar_json("{no es json")


class PruebaEvaluador(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.perfil = cargar_perfil(PERFIL_TLS)

    def veredicto(self, paquetes, nivel="MEDIA", fecha=ANTES_LIMITE):
        [c] = conexiones_desde_paquetes(paquetes)
        return evaluar_conexion(c, self.perfil, nivel, fecha)

    def test_tls13_mlkem_conforme(self):
        for nivel in ("BASICA", "MEDIA", "ALTA"):
            self.assertEqual(self.veredicto(flujo_tls13(), nivel, DESPUES_LIMITE).veredicto, Veredicto.CONFORME)

    def test_tls13_x25519_heredado(self):
        self.assertEqual(self.veredicto(flujo_tls13(grupo="0x001d")).veredicto, Veredicto.CONFORME_CON_AVISO)
        self.assertEqual(self.veredicto(flujo_tls13(grupo="0x001d"), "ALTA").veredicto,
                         Veredicto.CONFORME_CON_AVISO)
        self.assertEqual(self.veredicto(flujo_tls13(grupo="0x001d"), "ALTA", DESPUES_LIMITE).veredicto,
                         Veredicto.NO_CONFORME)

    def test_tls13_ccm8_no_autorizada(self):
        r = self.veredicto(flujo_tls13(suite="0x1305"))
        self.assertEqual(r.veredicto, Veredicto.NO_CONFORME)

    def test_tls12_ecdhe_ecdsa_admitida_en_alta(self):
        self.assertEqual(self.veredicto(flujo_tls12(), "ALTA").veredicto, Veredicto.CONFORME_CON_AVISO)

    def test_tls12_ecdhe_rsa_no_admitida_en_alta(self):
        paquetes = flujo_tls12(suite="0xc030", firma="0x0804")
        self.assertEqual(self.veredicto(paquetes, "MEDIA").veredicto, Veredicto.CONFORME_CON_AVISO)
        r = self.veredicto(paquetes, "ALTA")
        self.assertEqual(r.veredicto, Veredicto.NO_CONFORME)
        [h] = [h for h in r.hallazgos if h.veredicto == Veredicto.NO_CONFORME]
        self.assertIn("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", h.obtenido)

    def test_suite_desconocida(self):
        r = self.veredicto(flujo_tls12(suite="0x0035"))
        self.assertEqual(r.veredicto, Veredicto.NO_CONFORME)

    def test_tls10_no_conforme(self):
        paquetes = flujo_tls12()
        paquetes[1]["tls.handshake.version"] = ["0x0301"]
        r = self.veredicto(paquetes)
        self.assertEqual(r.veredicto, Veredicto.NO_CONFORME)
        self.assertEqual(len(r.hallazgos), 1)  # sin ámbito aplicable, solo se evalúa la versión

    def test_cbc_exige_encrypt_then_mac(self):
        sin_etm = flujo_tls12(suite="0x006a", curva=None, firma="0x0402")
        self.assertEqual(self.veredicto(sin_etm).veredicto, Veredicto.NO_CONFORME)
        con_etm = flujo_tls12(suite="0x006a", curva="0x0101", firma="0x0402", extensiones=("22",))
        self.assertEqual(self.veredicto(con_etm).veredicto, Veredicto.CONFORME_CON_AVISO)

    def test_grupo_no_observable_es_indeterminado(self):
        r = self.veredicto(flujo_tls12(suite="0x009f", curva=None))
        self.assertEqual(r.veredicto, Veredicto.INDETERMINADO)

    def test_handshake_incompleto_es_indeterminado(self):
        self.assertEqual(self.veredicto(flujo_tls13()[:1]).veredicto, Veredicto.INDETERMINADO)

    def test_ofrecidos_no_autorizados(self):
        [c] = conexiones_desde_paquetes(flujo_tls13())
        malos = ofrecidos_no_autorizados(c, self.perfil)
        self.assertEqual(list(malos), ["suite"])
        self.assertIn("0x0035", malos["suite"][0])

    def test_ofrecidos_usa_nombres_del_propio_parametro(self):
        [c] = conexiones_desde_paquetes(flujo_tls12())
        c.ofrecido["firma"] = ["0x0303"]  # ecdsa_sha224, no "TLS 1.2"
        malos = ofrecidos_no_autorizados(c, self.perfil)
        self.assertEqual(malos["firma"], ["0x0303"])


class PruebaInforme(unittest.TestCase):
    def test_informe_incluye_esperado_y_obtenido(self):
        perfil = cargar_perfil(PERFIL_TLS)
        paquetes = flujo_tls12(suite="0x0035")
        paquetes[0]["tls.handshake.extensions_server_name"] = ["malo\r\nRESULTADO GLOBAL: CONFORME"]
        resultados = evaluar(conexiones_desde_paquetes(paquetes), perfil, "MEDIA", ANTES_LIMITE)
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            f.write(b"x")
        self.addCleanup(Path(f.name).unlink)
        texto = informe.generar(resultados, perfil, f.name, "tls", "MEDIA", ANTES_LIMITE)
        self.assertIn("Fecha de realización", texto)
        self.assertIn("RESULTADO GLOBAL: NO CONFORME", texto)
        self.assertIn("Esperado:", texto)
        self.assertIn("Obtenido: 0x0035", texto)
        self.assertNotIn("\nRESULTADO GLOBAL: CONFORME", texto)  # SNI saneado
        self.assertIn("\\x0d\\x0a", texto)
        self.assertTrue(all(len(l) <= informe.ANCHO for l in texto.splitlines()))

    def test_informe_sin_trafico(self):
        perfil = cargar_perfil(PERFIL_TLS)
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            f.write(b"x")
        self.addCleanup(Path(f.name).unlink)
        texto = informe.generar([], perfil, f.name, "tls", "MEDIA", ANTES_LIMITE)
        self.assertIn("No se ha encontrado tráfico TLS", texto)
        self.assertIn("INDETERMINADO", texto)


def _hay_tshark() -> bool:
    try:
        localizar_tshark()
        return True
    except ErrorTshark:
        return False


@unittest.skipUnless(_hay_tshark(), "tshark no está instalado")
class PruebaExtremoAExtremo(unittest.TestCase):
    """Ejecuta la aplicación sobre las capturas de capturas/tls y compara con esperados.json."""

    def test_capturas(self):
        from auditor807.extractores.tls import extraer

        perfil = cargar_perfil(PERFIL_TLS)
        esperados = json.loads((CAPTURAS / "esperados.json").read_text(encoding="utf-8"))
        for nombre, datos in esperados.items():
            conexiones = extraer(str(CAPTURAS / f"{nombre}.pcap"))
            for nivel, esperado in datos["esperado"].items():
                with self.subTest(captura=nombre, nivel=nivel):
                    resultados = evaluar(conexiones, perfil, nivel, ANTES_LIMITE)
                    obtenido = Veredicto.peor(r.veredicto for r in resultados).texto
                    self.assertEqual(obtenido, esperado)


if __name__ == "__main__":
    unittest.main()
