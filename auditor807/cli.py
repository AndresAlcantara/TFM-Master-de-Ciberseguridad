"""Interfaz de línea de comandos.

Ejemplo:
    python -m auditor807 --pcap captura.pcap --protocolo tls --nivel ALTA
"""
from __future__ import annotations

import argparse
import sys
from datetime import date, datetime
from pathlib import Path

from . import __version__
from .auditoria import auditar
from .evaluador import NIVELES
from .extractores import EXTRACTORES
from .modelo import Veredicto
from .perfiles import ErrorPerfil
from .tshark import ErrorTshark

# Códigos de salida (2 coincide con el de argparse para errores de uso)
SALIDA_CONFORME = 0
SALIDA_NO_CONFORME = 1
SALIDA_ERROR = 2
SALIDA_INDETERMINADO = 3


def _fecha(texto: str) -> date:
    try:
        return date.fromisoformat(texto)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("usa el formato AAAA-MM-DD") from exc


def construir_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="auditor807",
        description="Audita una captura de tráfico frente a la guía CCN-STIC-807.",
    )
    p.add_argument("--pcap", required=True, help="ruta de la captura (pcap o pcapng)")
    p.add_argument("--protocolo", required=True, choices=sorted(EXTRACTORES),
                   help="protocolo que se quiere auditar")
    p.add_argument("--perfil", help="perfil XML (por defecto perfiles/<protocolo>.xml)")
    p.add_argument("--nivel", default="MEDIA", type=str.upper, choices=NIVELES,
                   help="categoría del sistema en el ENS (por defecto MEDIA)")
    p.add_argument("--fecha", type=_fecha, default=None,
                   help="fecha en la que se evalúa el cumplimiento, AAAA-MM-DD (por defecto hoy)")
    p.add_argument("--salida", help="fichero del informe (por defecto informe_<protocolo>_<fecha>.txt)")
    p.add_argument("--oscal", metavar="FICHERO",
                   help="guarda también los resultados en OSCAL Assessment Results (JSON)")
    p.add_argument("--tshark", help="ruta del ejecutable tshark si no está en el PATH")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = construir_parser().parse_args(argv)
    try:
        a = auditar(args.pcap, args.protocolo, args.nivel, args.fecha, args.perfil, args.tshark)
    except (ErrorPerfil, ErrorTshark) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return SALIDA_ERROR

    salida = Path(args.salida) if args.salida else Path(
        f"informe_{args.protocolo}_{datetime.now():%Y%m%d_%H%M%S}.txt")
    try:
        salida.write_text(a.informe, encoding="utf-8")
        if args.oscal:
            Path(args.oscal).write_text(a.informe_oscal, encoding="utf-8")
    except OSError as exc:
        print(f"Error: no se puede escribir el informe: {exc}", file=sys.stderr)
        return SALIDA_ERROR

    global_ = a.veredicto_global
    print(f"Resultado: {global_.texto} ({len(a.resultados)} conexiones). Informe: {salida}"
          + (f" (OSCAL: {args.oscal})" if args.oscal else ""))
    if global_ == Veredicto.NO_CONFORME:
        return SALIDA_NO_CONFORME
    if global_ == Veredicto.INDETERMINADO:
        return SALIDA_INDETERMINADO
    return SALIDA_CONFORME
