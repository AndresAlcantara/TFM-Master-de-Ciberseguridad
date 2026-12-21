"""Pruebas del flujo SSH.

Las unitarias usan paquetes con el formato de `tshark -T json -e ...`; la de
extremo a extremo recorre capturas/ssh y solo se ejecuta si hay tshark.
"""
from __future__ import annotations

import json
import unittest
from datetime import date
from pathlib import Path

from auditor807.evaluador import evaluar, evaluar_conexion
from auditor807.extractores.ssh import conexiones_desde_paquetes, negociar, version_de_banner
from auditor807.modelo import Veredicto
from auditor807.perfiles import cargar_perfil
from tests.test_tls import _hay_tshark

RAIZ = Path(__file__).resolve().parent.parent
PERFIL_SSH = RAIZ / "perfiles" / "ssh.xml"
CAPTURAS = RAIZ / "capturas" / "ssh"
HOY = date(2026, 12, 21)
DESPUES_LIMITE = date(2028, 1, 1)

CLIENTE_KEX = ("mlkem768x25519-sha256,curve25519-sha256,ecdh-sha2-nistp256,ecdh-sha2-nistp384,"
               "diffie-hellman-group-exchange-sha256,ext-info-c,kex-strict-c-v00@openssh.com")
CLIENTE_HOST = "ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,rsa-sha2-512"
CLIENTE_CIF = "chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com,aes128-ctr,aes256-ctr"
CLIENTE_MAC = "umac-64-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1"


def _p(frame, servidor, **campos):
    p = {
        "frame.number": [str(frame)], "tcp.stream": ["0"],
        "ip.src": ["10.0.0.2" if servidor else "10.0.0.1"], "ip.dst": ["10.0.0.1" if servidor else "10.0.0.2"],
        "tcp.srcport": ["22" if servidor else "50000"], "tcp.dstport": ["50000" if servidor else "22"],
        "ssh.direction": ["True" if servidor else "False"],
    }
    for k, v in campos.items():
        p["ssh." + k] = [v]
    return p


def kexinit(frame, servidor, kex, host, cif, mac):
    return _p(frame, servidor, message_code="20", kex_algorithms=kex, server_host_key_algorithms=host,
              encryption_algorithms_client_to_server=cif, encryption_algorithms_server_to_client=cif,
              mac_algorithms_client_to_server=mac, mac_algorithms_server_to_client=mac)


def flujo(kex="mlkem768x25519-sha256,ext-info-s", host="ecdsa-sha2-nistp256",
          cif="aes256-gcm@openssh.com", mac="hmac-sha2-256", banner="SSH-2.0-OpenSSH_9.9", gex_p=None):
    paquetes = [
        _p(4, True, protocol=banner),
        _p(5, False, protocol="SSH-2.0-OpenSSH_10.2"),
        kexinit(6, True, kex, host, cif, mac),
        kexinit(7, False, CLIENTE_KEX, CLIENTE_HOST, CLIENTE_CIF, CLIENTE_MAC),
    ]
    if gex_p is not None:
        paquetes.append(_p(9, True, message_code="31", **{"dh_gex.p": gex_p}))
    return paquetes


def modulo(bits: int) -> str:
    return "00" + format((1 << (bits - 1)) | 1, "x")


class PruebaExtractorSSH(unittest.TestCase):
    def test_negociacion_rfc4253(self):
        self.assertEqual(negociar(["a", "b", "c"], ["c", "b"]), "b")
        self.assertIsNone(negociar(["a"], ["b"]))

    def test_version_de_banner(self):
        self.assertEqual(version_de_banner("SSH-2.0-OpenSSH_10.2"), "2.0")
        self.assertEqual(version_de_banner("SSH-1.99-Cisco-1.25"), "1.99")
        self.assertIsNone(version_de_banner("HTTP/1.1 200 OK"))

    def test_flujo_completo(self):
        [c] = conexiones_desde_paquetes(flujo())
        self.assertEqual(c.cliente, "10.0.0.1:50000")
        self.assertEqual(c.servidor, "10.0.0.2:22")
        self.assertEqual(c.nombre_servidor, "SSH-2.0-OpenSSH_9.9")
        self.assertEqual(c.negociado["version"], ["2.0"])
        self.assertEqual(c.negociado["kex"], ["mlkem768x25519-sha256"])
        self.assertEqual(c.negociado["clave_host"], ["ecdsa-sha2-nistp256"])
        self.assertEqual(c.negociado["cifrado"], ["aes256-gcm@openssh.com"])
        self.assertEqual(c.negociado["mac"], [])  # AEAD: el MAC no se usa
        self.assertNotIn("ext-info-c", c.ofrecido["kex"])

    def test_pseudoalgoritmos_no_se_negocian(self):
        [c] = conexiones_desde_paquetes(flujo(kex="ext-info-s,ecdh-sha2-nistp384"))
        self.assertEqual(c.negociado["kex"], ["ecdh-sha2-nistp384"])

    def test_mac_con_ctr(self):
        [c] = conexiones_desde_paquetes(flujo(cif="aes256-ctr", mac="hmac-sha1"))
        self.assertEqual(c.negociado["mac"], ["hmac-sha1"])

    def test_modulo_gex(self):
        [c] = conexiones_desde_paquetes(flujo(kex="diffie-hellman-group-exchange-sha256", gex_p=modulo(3072)))
        self.assertEqual(c.atributos["modulo_dh_bits"], 3072)

    def test_sin_algoritmo_comun(self):
        [c] = conexiones_desde_paquetes(flujo(kex="diffie-hellman-group1-sha1"))
        self.assertFalse(c.completa)
        self.assertNotIn("kex", c.negociado)

    def test_solo_banners(self):
        [c] = conexiones_desde_paquetes(flujo()[:2])
        self.assertFalse(c.completa)


class PruebaEvaluadorSSH(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.perfil = cargar_perfil(PERFIL_SSH)

    def veredicto(self, paquetes, nivel="MEDIA", fecha=HOY):
        [c] = conexiones_desde_paquetes(paquetes)
        return evaluar_conexion(c, self.perfil, nivel, fecha)

    def test_mlkem_ecdsa_gcm(self):
        self.assertEqual(self.veredicto(flujo()).veredicto, Veredicto.CONFORME_CON_AVISO)
        # La clave de host ECDSA es L: en ALTA deja de valer en 2028
        self.assertEqual(self.veredicto(flujo(), "ALTA", DESPUES_LIMITE).veredicto, Veredicto.NO_CONFORME)

    def test_ed25519_no_autorizada(self):
        r = self.veredicto(flujo(host="ssh-ed25519"))
        self.assertEqual(r.veredicto, Veredicto.NO_CONFORME)
        self.assertTrue(any("ssh-ed25519" in h.obtenido for h in r.hallazgos
                            if h.veredicto == Veredicto.NO_CONFORME))

    def test_curve25519_no_autorizada(self):
        self.assertEqual(self.veredicto(flujo(kex="curve25519-sha256")).veredicto, Veredicto.NO_CONFORME)

    def test_chacha20_no_autorizada(self):
        self.assertEqual(self.veredicto(flujo(cif="chacha20-poly1305@openssh.com")).veredicto,
                         Veredicto.NO_CONFORME)

    def test_ctr_exige_mac_r(self):
        self.assertEqual(self.veredicto(flujo(cif="aes256-ctr", mac="hmac-sha2-512")).veredicto,
                         Veredicto.CONFORME_CON_AVISO)
        r = self.veredicto(flujo(cif="aes256-ctr", mac="hmac-sha1"))
        self.assertEqual(r.veredicto, Veredicto.NO_CONFORME)
        [h] = [h for h in r.hallazgos if h.parametro == "Algoritmo de cifrado"]
        self.assertIn("hmac-sha1", h.obtenido)

    def test_gex_modulo_minimo(self):
        gex = "diffie-hellman-group-exchange-sha256"
        self.assertEqual(self.veredicto(flujo(kex=gex, gex_p=modulo(2048))).veredicto, Veredicto.NO_CONFORME)
        self.assertEqual(self.veredicto(flujo(kex=gex, gex_p=modulo(4096))).veredicto,
                         Veredicto.CONFORME_CON_AVISO)
        self.assertEqual(self.veredicto(flujo(kex=gex)).veredicto, Veredicto.INDETERMINADO)

    def test_version_1_99(self):
        self.assertEqual(self.veredicto(flujo(banner="SSH-1.99-Antiguo")).veredicto, Veredicto.NO_CONFORME)


@unittest.skipUnless(_hay_tshark(), "tshark no está instalado")
class PruebaExtremoAExtremoSSH(unittest.TestCase):
    def test_capturas(self):
        from auditor807.extractores.ssh import extraer

        perfil = cargar_perfil(PERFIL_SSH)
        esperados = json.loads((CAPTURAS / "esperados.json").read_text(encoding="utf-8"))
        for nombre, datos in esperados.items():
            conexiones = extraer(str(CAPTURAS / f"{nombre}.pcap"))
            for nivel, esperado in datos["esperado"].items():
                with self.subTest(captura=nombre, nivel=nivel):
                    resultados = evaluar(conexiones, perfil, nivel, HOY)
                    self.assertEqual(Veredicto.peor(r.veredicto for r in resultados).texto, esperado)


if __name__ == "__main__":
    unittest.main()
