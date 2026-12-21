"""Generación del informe de auditoría en texto plano."""
from __future__ import annotations

import hashlib
from datetime import date, datetime
from pathlib import Path

from .evaluador import ofrecidos_no_autorizados
from .modelo import ResultadoConexion, Veredicto
from .perfiles import Perfil

ANCHO = 78
# Cómo se identifica el servidor en cada protocolo
ETIQUETA_NOMBRE = {"tls": "SNI", "ssh": "Banner"}


def limpiar(texto: object, maximo: int = 200) -> str:
    """Evita que datos de la captura (p. ej. el SNI) metan saltos de línea o
    caracteres de control en el informe."""
    s = str(texto)
    s = "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in s)
    return s if len(s) <= maximo else s[: maximo - 3] + "..."


def sha256_fichero(ruta: str | Path) -> str:
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        for bloque in iter(lambda: f.read(1 << 20), b""):
            h.update(bloque)
    return h.hexdigest()


def generar(resultados: list[ResultadoConexion], perfil: Perfil, pcap: str, protocolo: str,
            nivel: str, fecha_evaluacion: date, ahora: datetime | None = None) -> str:
    ahora = ahora or datetime.now().astimezone()
    lineas: list[str] = []
    w = lineas.append

    w("=" * ANCHO)
    w("INFORME DE AUDITORÍA DE TRÁFICO DE RED - CCN-STIC-807")
    w("=" * ANCHO)
    w(f"Fecha de realización : {ahora:%d/%m/%Y %H:%M:%S %z}")
    w(f"Captura              : {limpiar(Path(pcap).name)}")
    w(f"SHA-256 de la captura: {sha256_fichero(pcap)}")
    w(f"Protocolo analizado  : {protocolo.upper()}")
    w(f"Perfil               : {limpiar(Path(perfil.ruta).name)} (v{limpiar(perfil.version_perfil)}, "
      f"{limpiar(perfil.guia)} ed. {limpiar(perfil.edicion_guia)})")
    w(f"Categoría ENS        : {nivel}")
    w(f"Fecha de evaluación  : {fecha_evaluacion:%d/%m/%Y}")
    w("")

    total = len(resultados)
    cuenta = {v: 0 for v in Veredicto}
    for r in resultados:
        cuenta[r.veredicto] += 1
    global_ = Veredicto.peor(r.veredicto for r in resultados) if resultados else Veredicto.INDETERMINADO

    w("-" * ANCHO)
    w("RESUMEN")
    w("-" * ANCHO)
    if not resultados:
        w(f"No se ha encontrado tráfico {protocolo.upper()} en la captura.")
    else:
        w(f"Conexiones analizadas: {total}")
        for v in Veredicto:
            w(f"  {v.texto:<20}: {cuenta[v]}")
    w(f"RESULTADO GLOBAL     : {global_.texto}")
    w("")

    for r in resultados:
        c = r.conexion
        w("-" * ANCHO)
        w(f"Conexión {limpiar(c.id)}: {limpiar(c.cliente)} -> {limpiar(c.servidor)}"
          + (f"  [{ETIQUETA_NOMBRE.get(c.protocolo, 'Servidor')}: {limpiar(c.nombre_servidor)}]"
             if c.nombre_servidor else ""))
        w(f"Resultado: {r.veredicto.texto}")
        for h in r.hallazgos:
            marca = {
                Veredicto.CONFORME: "[OK]   ",
                Veredicto.CONFORME_CON_AVISO: "[AVISO]",
                Veredicto.INDETERMINADO: "[?]    ",
                Veredicto.NO_CONFORME: "[ERROR]",
            }[h.veredicto]
            w(f"  {marca} {h.parametro}: {limpiar(h.obtenido)}")
            if h.veredicto in (Veredicto.NO_CONFORME, Veredicto.INDETERMINADO):
                w(f"          Esperado: {limpiar(h.esperado)}")
                w(f"          Obtenido: {limpiar(h.obtenido)}")
            if h.detalle:
                w(f"          Motivo  : {limpiar(h.detalle)}")
        for nota in c.notas:
            w(f"  Nota: {limpiar(nota)}")
        malos = ofrecidos_no_autorizados(c, perfil)
        if malos:
            w("  Información: el cliente ofrece mecanismos no autorizados (no negociados):")
            for param, valores in malos.items():
                w(f"    - {param}: {limpiar(', '.join(valores), 400)}")
    w("=" * ANCHO)
    w("Fin del informe")
    return "\n".join(lineas) + "\n"
