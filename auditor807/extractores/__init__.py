"""Extractores de parámetros por protocolo."""
from __future__ import annotations

from typing import Callable

from ..modelo import Conexion
from . import ssh, tls

EXTRACTORES: dict[str, Callable[..., list[Conexion]]] = {
    "tls": tls.extraer,
    "ssh": ssh.extraer,
    # "ipsec": ipsec.extraer, # pendiente
}
