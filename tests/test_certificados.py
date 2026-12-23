"""Pruebas del certificado del servidor (TLS 1.2) y de los grupos DHE.

Los certificados se construyen aquí en DER con un codificador mínimo, para
probar el lector sin depender de OpenSSL ni de tshark.
"""
from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from datetime import date
from pathlib import Path

from auditor807 import grupos_dh, x509
from auditor807.evaluador import evaluar_conexion
from auditor807.extractores.tls import conexiones_desde_paquetes
from auditor807.modelo import Conexion, Veredicto
from auditor807.perfiles import cargar_perfil
from tests.test_tls import PERFIL_TLS

FECHA = date(2026, 12, 23)


# ----------------------------------------------------------------- codificador DER mínimo
def _tlv(etiqueta: int, contenido: bytes) -> bytes:
    n = len(contenido)
    if n < 0x80:
        longitud = bytes([n])
    else:
        cuerpo = n.to_bytes((n.bit_length() + 7) // 8, "big")
        longitud = bytes([0x80 | len(cuerpo)]) + cuerpo
    return bytes([etiqueta]) + longitud + contenido


def seq(*partes: bytes) -> bytes:
    return _tlv(0x30, b"".join(partes))


def entero(n: int) -> bytes:
    cuerpo = n.to_bytes(n.bit_length() // 8 + 1, "big")  # con byte de signo
    return _tlv(0x02, cuerpo)


def oid(texto: str) -> bytes:
    numeros = [int(x) for x in texto.split(".")]
    salida = bytearray([40 * numeros[0] + numeros[1]])
    for n in numeros[2:]:
        trozos = [n & 0x7F]
        n >>= 7
        while n:
            trozos.append(0x80 | (n & 0x7F))
            n >>= 7
        salida += bytes(reversed(trozos))
    return _tlv(0x06, bytes(salida))


def bits(contenido: bytes) -> bytes:
    return _tlv(0x03, b"\x00" + contenido)


def algoritmo(identificador: str, parametros: bytes = b"\x05\x00") -> bytes:
    return seq(oid(identificador), parametros)


def certificado(spki: bytes, firma: str = "1.2.840.113549.1.1.11", con_version: bool = True) -> bytes:
    tbs = seq(
        _tlv(0xA0, entero(2)) if con_version else b"",
        entero(1234),
        algoritmo(firma),
        seq(), seq(), seq(),  # issuer, validity, subject (vacíos: no se leen)
        spki,
    )
    return seq(tbs, algoritmo(firma), bits(b"\x00" * 16))


def spki_rsa(tamano: int) -> bytes:
    modulo = (1 << (tamano - 1)) | 1
    return seq(algoritmo(x509.OID_RSA), bits(seq(entero(modulo), entero(65537))))


def spki_ec(curva: str) -> bytes:
    return seq(seq(oid(x509.OID_EC), oid(curva)), bits(b"\x04" + b"\x01" * 64))


# ----------------------------------------------------------------- lector X.509
class PruebaLectorCertificados(unittest.TestCase):
    def test_rsa(self):
        datos = x509.leer(certificado(spki_rsa(3072)))
        self.assertEqual((datos.clave, datos.bits, datos.firma), ("rsa", 3072, "1.2.840.113549.1.1.11"))

    def test_rsa_sin_campo_version(self):
        self.assertEqual(x509.leer(certificado(spki_rsa(2048), con_version=False)).bits, 2048)

    def test_curva_eliptica(self):
        datos = x509.leer(certificado(spki_ec("1.3.132.0.34"), firma="1.2.840.10045.4.3.3"))
        self.assertEqual((datos.clave, datos.bits, datos.firma), ("ec:1.3.132.0.34", None, "1.2.840.10045.4.3.3"))

    def test_curva_explicita(self):
        spki = seq(seq(oid(x509.OID_EC), seq(entero(1))), bits(b"\x04" + b"\x01" * 64))
        self.assertEqual(x509.leer(certificado(spki)).clave, "ec:explicita")

    def test_ed25519(self):
        spki = seq(seq(oid(x509.OID_ED25519)), bits(b"\x01" * 32))
        self.assertEqual(x509.leer(certificado(spki, firma="1.3.101.112")).clave, "ed25519")

    def test_dsa(self):
        p = (1 << 3071) | 1
        spki = seq(seq(oid(x509.OID_DSA), seq(entero(p), entero(3), entero(2))), bits(entero(5)))
        datos = x509.leer(certificado(spki))
        self.assertEqual((datos.clave, datos.bits), ("dsa", 3072))

    def test_rechaza_datos_corruptos(self):
        bueno = certificado(spki_rsa(3072))
        casos = {
            "vacío": b"",
            "truncado": bueno[:100],
            "no es una secuencia": b"\x02\x01\x00",
            "longitud excesiva": b"\x30\x84\xff\xff\xff\xff" + bueno[4:],
            "longitud indefinida": b"\x30\x80" + bueno[4:],
            "demasiado grande": b"\x30" + b"\x00" * (x509.TAMANO_MAXIMO + 1),
        }
        for caso, der in casos.items():
            with self.subTest(caso=caso):
                with self.assertRaises(x509.ErrorCertificado):
                    x509.leer(der)


# ----------------------------------------------------------------- grupos DH
class PruebaGruposDH(unittest.TestCase):
    def test_ffdhe2048_coincide_con_la_rfc(self):
        primo = next(p for p, (valor, _) in grupos_dh.primos_conocidos().items() if valor == "0x0100")
        texto = f"{primo:X}"
        # Inicio y final del primo publicado en la RFC 7919
        self.assertTrue(texto.startswith("FFFFFFFFFFFFFFFFADF85458A2BB4A9A"))
        self.assertTrue(texto.endswith("886B423861285C97FFFFFFFFFFFFFFFF"))
        self.assertEqual(primo.bit_length(), 2048)

    def test_identifica_por_el_primo(self):
        primos = {valor: p for p, (valor, _) in grupos_dh.primos_conocidos().items()}
        self.assertEqual(grupos_dh.identificar(primos["0x0101"]), ("0x0101", "ffdhe3072"))
        self.assertEqual(grupos_dh.identificar(primos["MODP 3072 (RFC 3526)"])[0], "MODP 3072 (RFC 3526)")

    def test_primo_no_estandar(self):
        valor, nombre = grupos_dh.identificar((1 << 3071) + 12345)
        self.assertEqual(valor, "grupo DH no estándar de 3072 bits")
        self.assertEqual(nombre, valor)

    @unittest.skipUnless(shutil.which("openssl"), "requiere openssl")
    def test_coinciden_con_openssl(self):
        """Los primos calculados son los mismos que los grupos con nombre de OpenSSL."""
        conocidos = {nombre: p for p, (_, nombre) in grupos_dh.primos_conocidos().items()}
        with tempfile.TemporaryDirectory() as tmp:
            for grupo, nombre in (("ffdhe2048", "ffdhe2048"), ("ffdhe4096", "ffdhe4096"),
                                  ("modp_2048", "MODP 2048 (RFC 3526)")):
                with self.subTest(grupo=grupo):
                    ruta = Path(tmp) / f"{grupo}.pem"
                    subprocess.run(["openssl", "genpkey", "-genparam", "-algorithm", "DH",
                                    "-pkeyopt", f"group:{grupo}", "-out", str(ruta)],
                                   check=True, capture_output=True)
                    salida = subprocess.run(["openssl", "asn1parse", "-in", str(ruta)],
                                            check=True, capture_output=True, text=True).stdout
                    primo = int(salida.split("INTEGER")[1].split(":")[1].split()[0], 16)
                    self.assertEqual(primo, conocidos[nombre])


# ----------------------------------------------------------------- extractor y evaluación
def _paquetes_tls12(cert_der: bytes | None, primo: int | None = None) -> list[dict]:
    """ClientHello y respuesta del servidor (ServerHello, Certificate, ServerKeyExchange)."""
    ida = {"ip.src": ["10.0.0.1"], "ip.dst": ["10.0.0.2"], "tcp.srcport": ["50000"], "tcp.dstport": ["443"]}
    vuelta = {"ip.src": ["10.0.0.2"], "ip.dst": ["10.0.0.1"], "tcp.srcport": ["443"], "tcp.dstport": ["50000"]}
    servidor = {
        "frame.number": ["2"], "tcp.stream": ["0"], **vuelta,
        "tls.handshake.type": ["2", "11", "12"] if cert_der else ["2", "12"],
        "tls.handshake.version": ["0x0303"],
        "tls.handshake.ciphersuite": ["0x009f" if primo else "0xc030"],
        "tls.handshake.sig_hash_alg": ["0x0804"],
    }
    if cert_der:
        servidor["tls.handshake.certificate"] = [cert_der.hex()]
    if primo:
        servidor["tls.handshake.p"] = [f"{primo:x}"]
    else:
        servidor["tls.handshake.server_named_curve"] = ["0x0018"]
    return [
        {"frame.number": ["1"], "tcp.stream": ["0"], **ida, "tls.handshake.type": ["1"],
         "tls.handshake.version": ["0x0303"], "tls.handshake.ciphersuite": ["0xc030"]},
        servidor,
    ]


class PruebaCertificadoEnTLS12(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.perfil = cargar_perfil(PERFIL_TLS)

    def _evaluar(self, paquetes, nivel="MEDIA"):
        conexion = conexiones_desde_paquetes(paquetes)[0]
        return conexion, evaluar_conexion(conexion, self.perfil, nivel, FECHA)

    def _hallazgo(self, resultado, parametro):
        return next(h for h in resultado.hallazgos if h.parametro == parametro)

    def test_rsa_3072_heredado(self):
        conexion, r = self._evaluar(_paquetes_tls12(certificado(spki_rsa(3072))))
        self.assertEqual(conexion.atributos["bits_clave_certificado"], 3072)
        h = self._hallazgo(r, "Clave pública del certificado del servidor")
        self.assertEqual(h.veredicto, Veredicto.CONFORME_CON_AVISO)
        self.assertEqual(h.obtenido, "RSA con módulo de 3072 bits")
        self.assertEqual(r.veredicto, Veredicto.CONFORME_CON_AVISO)

    def test_rsa_2048_no_conforme(self):
        _, r = self._evaluar(_paquetes_tls12(certificado(spki_rsa(2048))))
        h = self._hallazgo(r, "Clave pública del certificado del servidor")
        self.assertEqual(h.veredicto, Veredicto.NO_CONFORME)
        self.assertIn("2048 bits", h.obtenido)
        self.assertIn("3072", h.esperado)

    def test_firma_sha1_no_conforme(self):
        _, r = self._evaluar(_paquetes_tls12(certificado(spki_rsa(3072), firma="1.2.840.113549.1.1.5")))
        h = self._hallazgo(r, "Algoritmo de firma del certificado")
        self.assertEqual(h.veredicto, Veredicto.NO_CONFORME)
        self.assertIn("sha1WithRSAEncryption", h.obtenido)

    def test_curva_no_autorizada(self):
        # secp256k1 (la de Bitcoin) no está en la Tabla 3-4
        cert = certificado(spki_ec("1.3.132.0.10"), firma="1.2.840.10045.4.3.2")
        _, r = self._evaluar(_paquetes_tls12(cert))
        self.assertEqual(self._hallazgo(r, "Clave pública del certificado del servidor").veredicto,
                         Veredicto.NO_CONFORME)

    def test_sin_certificado_no_aplica(self):
        conexion, r = self._evaluar(_paquetes_tls12(None))
        self.assertEqual(conexion.negociado["clave_certificado"], [])
        self.assertTrue(any("Sin certificado" in n for n in conexion.notas))
        self.assertFalse(any(h.parametro.startswith("Clave pública") for h in r.hallazgos))

    def test_certificado_ilegible_es_indeterminado(self):
        paquetes = _paquetes_tls12(certificado(spki_rsa(3072)))
        paquetes[1]["tls.handshake.certificate"] = ["3082ffff00"]
        conexion, r = self._evaluar(paquetes)
        self.assertTrue(any("No se ha podido interpretar el certificado" in n for n in conexion.notas))
        h = self._hallazgo(r, "Clave pública del certificado del servidor")
        self.assertEqual(h.veredicto, Veredicto.INDETERMINADO)

    def test_tls13_no_evalua_certificado(self):
        conexion = Conexion(id="0", protocolo="tls", cliente="a", servidor="b",
                            negociado={"version": ["0x0304"], "suite": ["0x1302"], "grupo": ["0x11EC"]})
        r = evaluar_conexion(conexion, self.perfil, "MEDIA", FECHA)
        self.assertEqual(r.veredicto, Veredicto.CONFORME)

    def test_dhe_ffdhe3072(self):
        primo = next(p for p, (valor, _) in grupos_dh.primos_conocidos().items() if valor == "0x0101")
        conexion, r = self._evaluar(_paquetes_tls12(certificado(spki_rsa(3072)), primo))
        self.assertEqual(conexion.negociado["grupo"], ["0x0101"])
        self.assertEqual(self._hallazgo(r, "Grupo DH / curva elíptica").veredicto, Veredicto.CONFORME_CON_AVISO)

    def test_dhe_grupo_propio_no_conforme(self):
        """Un primo propio no es un grupo de la Tabla 4-3, aunque tenga 3072 bits."""
        conexion, r = self._evaluar(_paquetes_tls12(certificado(spki_rsa(3072)), (1 << 3071) + 12345))
        h = self._hallazgo(r, "Grupo DH / curva elíptica")
        self.assertEqual(h.veredicto, Veredicto.NO_CONFORME)
        self.assertIn("no estándar de 3072 bits", h.obtenido)
        self.assertEqual(conexion.atributos["bits_grupo"], 3072)


if __name__ == "__main__":
    unittest.main()
