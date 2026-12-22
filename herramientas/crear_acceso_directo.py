"""Crea en Windows un acceso directo a la interfaz gráfica, con el icono de la aplicación.

Ejecútalo una vez con el mismo Python con el que vas a usar la aplicación:

    python herramientas\\crear_acceso_directo.py               (en el Escritorio)
    python herramientas\\crear_acceso_directo.py --menu-inicio (también en el menú Inicio)

El acceso directo abre Auditor807.pyw con pythonw.exe (sin consola) y usa
recursos\\icono.ico. Si mueves la carpeta del proyecto, vuelve a ejecutarlo.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

PROYECTO = Path(__file__).resolve().parent.parent
NOMBRE = "Auditor 807"

# Las rutas llegan por variables de entorno: así no hay que escapar nada dentro del script.
SCRIPT_POWERSHELL = r"""
$ErrorActionPreference = 'Stop'
$shell = New-Object -ComObject WScript.Shell
foreach ($carpeta in $env:AUD_CARPETAS.Split('|')) {
    $dir = [Environment]::GetFolderPath($carpeta)
    $ruta = Join-Path $dir ($env:AUD_NOMBRE + '.lnk')
    $lnk = $shell.CreateShortcut($ruta)
    $lnk.TargetPath = $env:AUD_PYTHONW
    $lnk.Arguments = '"' + $env:AUD_LANZADOR + '"'
    $lnk.WorkingDirectory = $env:AUD_PROYECTO
    $lnk.IconLocation = $env:AUD_ICONO + ',0'
    $lnk.Description = 'Auditoría de tráfico de red según la guía CCN-STIC-807'
    $lnk.Save()
    Write-Output $ruta
}
"""


def localizar_pythonw(python: Path) -> Path:
    """pythonw.exe está junto a python.exe (también dentro de un entorno virtual)."""
    candidato = python.with_name("pythonw.exe")
    return candidato if candidato.is_file() else python


def preparar(menu_inicio: bool, python: Path | None = None) -> tuple[list[str], dict[str, str]]:
    """Devuelve la orden de PowerShell y las variables de entorno que necesita."""
    carpetas = ["Desktop"] + (["Programs"] if menu_inicio else [])
    entorno = {
        "AUD_CARPETAS": "|".join(carpetas),
        "AUD_NOMBRE": NOMBRE,
        "AUD_PYTHONW": str(localizar_pythonw(python or Path(sys.executable))),
        "AUD_LANZADOR": str(PROYECTO / "Auditor807.pyw"),
        "AUD_PROYECTO": str(PROYECTO),
        "AUD_ICONO": str(PROYECTO / "recursos" / "icono.ico"),
    }
    orden = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", SCRIPT_POWERSHELL]
    return orden, entorno


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Crea el acceso directo de Auditor 807 en Windows.")
    parser.add_argument("--menu-inicio", action="store_true", help="crearlo también en el menú Inicio")
    args = parser.parse_args(argv)

    if sys.platform != "win32":
        print("Este script es para Windows. En macOS usa Auditor807.app.", file=sys.stderr)
        return 2

    orden, entorno = preparar(args.menu_inicio)
    if not Path(entorno["AUD_ICONO"]).is_file():
        print(f"No se encuentra el icono: {entorno['AUD_ICONO']}", file=sys.stderr)
        return 2

    proc = subprocess.run(orden, env={**os.environ, **entorno}, capture_output=True, text=True)
    if proc.returncode != 0:
        print("No se ha podido crear el acceso directo:\n" + proc.stderr.strip(), file=sys.stderr)
        return 1
    for ruta in filter(None, (l.strip() for l in proc.stdout.splitlines())):
        print(f"Acceso directo creado: {ruta}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
