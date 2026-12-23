"""Modelo de datos común a todos los protocolos.

Los extractores (TLS, SSH, IPsec) convierten la captura en objetos `Conexion`.
El evaluador solo trabaja con estos objetos, de modo que no depende ni del
formato de la captura ni del formato del perfil XML.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Veredicto(Enum):
    """Resultado de una comprobación. El orden refleja la gravedad."""

    CONFORME = 0
    CONFORME_CON_AVISO = 1
    INDETERMINADO = 2
    NO_CONFORME = 3

    @property
    def texto(self) -> str:
        return {
            Veredicto.CONFORME: "CONFORME",
            Veredicto.CONFORME_CON_AVISO: "CONFORME CON AVISO",
            Veredicto.INDETERMINADO: "INDETERMINADO",
            Veredicto.NO_CONFORME: "NO CONFORME",
        }[self]

    @staticmethod
    def peor(veredictos) -> "Veredicto":
        lista = list(veredictos)
        if not lista:
            return Veredicto.INDETERMINADO
        return max(lista, key=lambda v: v.value)


@dataclass
class Conexion:
    """Una sesión del protocolo auditado observada en la captura.

    `negociado` guarda lo que se acordó finalmente (lo que decide el veredicto).
    `ofrecido` guarda lo que propuso el cliente (solo informativo).
    Los valores son identificadores normalizados (por ejemplo "0x1302").
    """

    id: str
    protocolo: str
    cliente: str
    servidor: str
    nombre_servidor: str | None = None
    negociado: dict[str, list[str]] = field(default_factory=dict)
    ofrecido: dict[str, list[str]] = field(default_factory=dict)
    extensiones_servidor: list[str] = field(default_factory=list)
    # Tamaños observados, "bits_<parámetro>": p. ej. {"bits_kex": 3072} (módulo DH en SSH)
    atributos: dict[str, int] = field(default_factory=dict)
    completa: bool = True
    notas: list[str] = field(default_factory=list)


@dataclass
class Hallazgo:
    """Resultado de comprobar un parámetro concreto de una conexión."""

    parametro: str
    obtenido: str
    esperado: str
    veredicto: Veredicto
    detalle: str = ""
    parametro_id: str = ""  # identificador del parámetro en el perfil (p. ej. "suite")


@dataclass
class ResultadoConexion:
    conexion: Conexion
    hallazgos: list[Hallazgo]

    @property
    def veredicto(self) -> Veredicto:
        veredictos = [h.veredicto for h in self.hallazgos]
        if not self.conexion.completa:
            veredictos.append(Veredicto.INDETERMINADO)
        return Veredicto.peor(veredictos)
