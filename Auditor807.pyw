"""Lanzador de la interfaz gráfica: abrir con doble clic (se ejecuta sin consola)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from auditor807.gui import main  # noqa: E402

main()
