"""Motor de auditoría común a la línea de comandos y a la interfaz gráfica."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path

from . import informe, oscal
from .evaluador import evaluar
from .extractores import EXTRACTORES
from .modelo import ResultadoConexion, Veredicto
from .perfiles import ErrorPerfil, Perfil, cargar_perfil

RAIZ = Path(__file__).resolve().parent.parent
PERFILES_POR_DEFECTO = RAIZ / "perfiles"


def perfil_por_defecto(protocolo: str) -> Path:
    return PERFILES_POR_DEFECTO / f"{protocolo}.xml"


@dataclass
class Auditoria:
    pcap: str
    protocolo: str
    nivel: str
    fecha: date
    perfil: Perfil
    resultados: list[ResultadoConexion]
    informe: str             # texto plano (.txt)
    informe_oscal: str = ""  # OSCAL Assessment Results (JSON)

    @property
    def veredicto_global(self) -> Veredicto:
        if not self.resultados:
            return Veredicto.INDETERMINADO
        return Veredicto.peor(r.veredicto for r in self.resultados)


def auditar(pcap: str, protocolo: str, nivel: str, fecha: date | None = None,
            ruta_perfil: str | Path | None = None, tshark: str | None = None) -> Auditoria:
    """Ejecuta la auditoría completa. Lanza ErrorPerfil o ErrorTshark si algo falla."""
    if protocolo not in EXTRACTORES:
        raise ErrorPerfil(f"Protocolo no soportado: {protocolo}")
    fecha = fecha or date.today()
    perfil = cargar_perfil(ruta_perfil or perfil_por_defecto(protocolo))
    if perfil.protocolo != protocolo:
        raise ErrorPerfil(f"El perfil es de {perfil.protocolo.upper()} y se ha pedido {protocolo.upper()}")
    conexiones = EXTRACTORES[protocolo](pcap, tshark=tshark)
    resultados = evaluar(conexiones, perfil, nivel, fecha)
    ahora = datetime.now().astimezone()
    texto = informe.generar(resultados, perfil, pcap, protocolo, nivel, fecha, ahora)
    resultados_oscal = oscal.generar_oscal(resultados, perfil, pcap, protocolo, nivel, fecha, ahora)
    return Auditoria(pcap, protocolo, nivel, fecha, perfil, resultados, texto, resultados_oscal)
