"""Lectura de capturas PCAP/PCAPNG mediante tshark.

Se invoca tshark como proceso externo (sin shell) y se lee su salida JSON
con solo los campos que necesita cada extractor. Cada paquete se devuelve
como un diccionario {campo: [valores]}.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

RUTAS_WINDOWS = (
    r"C:\Program Files\Wireshark\tshark.exe",
    r"C:\Program Files (x86)\Wireshark\tshark.exe",
)
TIEMPO_MAXIMO_S = 300

Paquete = dict[str, list[str]]


class ErrorTshark(Exception):
    """tshark no está disponible o no ha podido leer la captura."""


def localizar_tshark(ruta_explicita: str | None = None) -> str:
    candidatos = []
    if ruta_explicita:
        candidatos.append(ruta_explicita)
    if os.environ.get("TSHARK"):
        candidatos.append(os.environ["TSHARK"])
    encontrado = shutil.which("tshark")
    if encontrado:
        candidatos.append(encontrado)
    candidatos.extend(RUTAS_WINDOWS)
    for c in candidatos:
        if c and Path(c).is_file():
            return c
    raise ErrorTshark(
        "No se encuentra tshark. Instala Wireshark (incluye tshark) o indica la "
        "ruta con --tshark o con la variable de entorno TSHARK."
    )


def leer_paquetes(pcap: str | Path, filtro: str, campos: list[str],
                  tshark: str | None = None) -> list[Paquete]:
    """Devuelve los paquetes de `pcap` que cumplen `filtro`, con los `campos` pedidos."""
    pcap = Path(pcap)
    if not pcap.is_file():
        raise ErrorTshark(f"No existe la captura: {pcap}")

    ejecutable = localizar_tshark(tshark)
    orden = [ejecutable, "-n", "-r", str(pcap), "-Y", filtro, "-T", "json"]
    for campo in campos:
        orden += ["-e", campo]

    try:
        proc = subprocess.run(
            orden, capture_output=True, timeout=TIEMPO_MAXIMO_S, check=False,
            # En Windows, evita que se abra una consola al usar la interfaz gráfica
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except subprocess.TimeoutExpired as exc:
        raise ErrorTshark(f"tshark ha superado el tiempo máximo ({TIEMPO_MAXIMO_S} s)") from exc
    except OSError as exc:
        raise ErrorTshark(f"No se ha podido ejecutar tshark: {exc}") from exc

    if proc.returncode != 0:
        error = proc.stderr.decode("utf-8", "replace").strip()
        raise ErrorTshark(f"tshark no ha podido leer la captura: {error[:500]}")

    return interpretar_json(proc.stdout)


def interpretar_json(salida: bytes | str) -> list[Paquete]:
    """Convierte la salida `tshark -T json -e ...` en una lista de paquetes."""
    texto = salida.decode("utf-8", "replace") if isinstance(salida, bytes) else salida
    if not texto.strip():
        return []
    try:
        datos = json.loads(texto)
    except json.JSONDecodeError as exc:
        raise ErrorTshark(f"Salida de tshark no válida: {exc}") from exc

    paquetes: list[Paquete] = []
    for entrada in datos:
        capas = entrada.get("_source", {}).get("layers", {})
        paquete: Paquete = {}
        for campo, valores in capas.items():
            if isinstance(valores, list):
                paquete[campo] = [str(v) for v in valores]
            else:
                paquete[campo] = [str(valores)]
        paquetes.append(paquete)
    return paquetes
