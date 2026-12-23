"""Generación del informe de auditoría en texto plano (.txt), el que pide el enunciado.

La versión para otras herramientas, en OSCAL Assessment Results, está en oscal.py.

Todo lo que procede de la captura (SNI, banner de SSH, valores ofrecidos) es un
dato no confiable: se sustituyen los caracteres de control para que no puedan
alterar la estructura del informe.
"""
from __future__ import annotations

import hashlib
import textwrap
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path

from . import __version__
from .evaluador import ofrecidos_no_autorizados
from .modelo import ResultadoConexion, Veredicto
from .perfiles import Perfil

ANCHO = 88
# Cómo se identifica el servidor en cada protocolo
ETIQUETA_NOMBRE = {"tls": "SNI", "ssh": "Banner"}
MARCA = {
    Veredicto.CONFORME: "[ OK  ]",
    Veredicto.CONFORME_CON_AVISO: "[AVISO]",
    Veredicto.INDETERMINADO: "[  ?  ]",
    Veredicto.NO_CONFORME: "[ERROR]",
}
# Motivo de un mecanismo L sin más condiciones: se explica una vez en la leyenda
MOTIVO_HEREDADO = "mecanismo heredado (L): autorizado, pero no apto para una configuración QR"
MOTIVO_ALTA_TEMPORAL = "mecanismo L admitido en ALTA solo hasta el "
NIVEL_LEGIBLE = {"BASICA": "BÁSICA", "MEDIA": "MEDIA", "ALTA": "ALTA"}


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


# ------------------------------------------------------------------ datos comunes
@dataclass
class _Linea:
    veredicto: Veredicto
    parametro: str
    obtenido: str
    esperado: str
    motivo: str


@dataclass
class _Conexion:
    id: str
    cliente: str
    servidor: str
    nombre: str          # "SNI: ..." o "Banner: ...", o vacío
    veredicto: Veredicto
    lineas: list[_Linea] = field(default_factory=list)
    notas: list[str] = field(default_factory=list)
    ofrecidos: list[tuple[str, str]] = field(default_factory=list)  # (parámetro, valores)


@dataclass
class _Datos:
    cabecera: list[tuple[str, str]]
    protocolo: str
    nivel: str
    fecha_evaluacion: date
    global_: Veredicto
    cuenta: dict[Veredicto, int]
    conexiones: list[_Conexion]
    limite_alta: date | None = None


def _preparar(resultados: list[ResultadoConexion], perfil: Perfil, pcap: str, protocolo: str,
              nivel: str, fecha_evaluacion: date, ahora: datetime | None) -> _Datos:
    ahora = ahora or datetime.now().astimezone()
    cabecera = [
        ("Fecha de realización", f"{ahora:%d/%m/%Y %H:%M:%S %z}".strip()),
        ("Captura", limpiar(Path(pcap).name)),
        ("SHA-256 de la captura", sha256_fichero(pcap)),
        ("Protocolo analizado", protocolo.upper()),
        ("Perfil", f"{limpiar(Path(perfil.ruta).name)} (v{limpiar(perfil.version_perfil)}, "
                   f"{limpiar(perfil.guia)} ed. {limpiar(perfil.edicion_guia)})"),
        ("Categoría ENS", NIVEL_LEGIBLE.get(nivel, nivel)),
        ("Fecha de evaluación", f"{fecha_evaluacion:%d/%m/%Y}"),
    ]
    cuenta = {v: 0 for v in Veredicto}
    conexiones = []
    for r in resultados:
        c = r.conexion
        cuenta[r.veredicto] += 1
        nombre = (f"{ETIQUETA_NOMBRE.get(c.protocolo, 'Servidor')}: {limpiar(c.nombre_servidor)}"
                  if c.nombre_servidor else "")
        con = _Conexion(limpiar(c.id), limpiar(c.cliente), limpiar(c.servidor), nombre, r.veredicto)
        for h in r.hallazgos:
            con.lineas.append(_Linea(h.veredicto, h.parametro, limpiar(h.obtenido), limpiar(h.esperado),
                                     limpiar(h.detalle)))
        con.notas = [limpiar(n, 400) for n in c.notas]
        con.ofrecidos = [(perfil.nombre_parametro(p), limpiar(", ".join(v), 600))
                         for p, v in ofrecidos_no_autorizados(c, perfil).items()]
        conexiones.append(con)
    global_ = Veredicto.peor(r.veredicto for r in resultados) if resultados else Veredicto.INDETERMINADO
    return _Datos(cabecera, protocolo.upper(), NIVEL_LEGIBLE.get(nivel, nivel), fecha_evaluacion,
                  global_, cuenta, conexiones, perfil.fecha_limite_alta)


def _resumen_corto(d: _Datos) -> str:
    n = len(d.conexiones)
    if n == 0:
        return f"Sin tráfico {d.protocolo} en la captura"
    return (f"{n} conexión{'es' if n != 1 else ''} {d.protocolo} · categoría {d.nivel} · "
            f"evaluado a {d.fecha_evaluacion:%d/%m/%Y}")


def _mostrar_motivo(linea: _Linea) -> bool:
    """Los motivos que se repiten en todos los avisos se explican una vez en la leyenda."""
    if linea.veredicto == Veredicto.CONFORME_CON_AVISO and (
            linea.motivo == MOTIVO_HEREDADO or linea.motivo.startswith(MOTIVO_ALTA_TEMPORAL)):
        return False
    return bool(linea.motivo)


def _leyenda(d: _Datos) -> list[tuple[Veredicto, str]]:
    aviso = ("Mecanismo heredado (L), autorizado pero no apto para una configuración resistente "
             "a la computación cuántica (QR).")
    if d.nivel == "ALTA" and d.limite_alta:
        aviso += (f" En categoría ALTA solo se admite hasta el {d.limite_alta:%d/%m/%Y} "
                  "(apartado 6 de la guía), salvo que se indique otro motivo.")
    return [
        (Veredicto.CONFORME, "Mecanismo recomendado (R)."),
        (Veredicto.CONFORME_CON_AVISO, aviso),
        (Veredicto.INDETERMINADO, "La captura no permite comprobarlo."),
        (Veredicto.NO_CONFORME, "Mecanismo no autorizado o condición de la guía incumplida."),
    ]


FRASE_PEOR = "El resultado de cada conexión es el peor de sus parámetros, y el global, el peor de las conexiones."


# ------------------------------------------------------------------ texto plano
def _envolver(texto: str, sangria: int, primera: str = "") -> list[str]:
    """Parte `texto` en líneas de ANCHO columnas con sangría francesa."""
    prefijo = primera or " " * sangria
    return textwrap.wrap(texto, ANCHO, initial_indent=prefijo, subsequent_indent=" " * sangria,
                         break_long_words=True, break_on_hyphens=False) or [prefijo.rstrip()]


def _texto(d: _Datos) -> str:
    lineas: list[str] = []
    w = lineas.append

    def seccion(titulo: str) -> None:
        w("")
        w(titulo)
        w("-" * ANCHO)

    w("=" * ANCHO)
    w("INFORME DE AUDITORÍA DE TRÁFICO DE RED · CCN-STIC-807".center(ANCHO).rstrip())
    w("=" * ANCHO)
    w("")
    w(f"  RESULTADO GLOBAL: {d.global_.texto}")
    w(f"  {_resumen_corto(d)}")

    seccion("DATOS DE LA AUDITORÍA")
    for etiqueta, valor in d.cabecera:
        w(f"  {etiqueta:<22}{valor}")

    seccion("RESUMEN")
    if not d.conexiones:
        w(f"  No se ha encontrado tráfico {d.protocolo} en la captura.")
    else:
        for v in Veredicto:
            w(f"  {v.texto.capitalize():<22}{d.cuenta[v]}")
        w("")
        w(f"  {'#':<5}{'Cliente':<24}{'Servidor':<24}Resultado")
        for c in d.conexiones:
            w(f"  {c.id[:4]:<5}{c.cliente[:23]:<24}{c.servidor[:23]:<24}{c.veredicto.texto}")

    for c in d.conexiones:
        seccion(f"CONEXIÓN {c.id} · {c.veredicto.texto}")
        w(f"  {c.cliente} -> {c.servidor}" + (f"   {c.nombre}" if c.nombre else ""))
        w("")
        for l in c.lineas:
            if l.veredicto in (Veredicto.NO_CONFORME, Veredicto.INDETERMINADO):
                # Incumplimiento: lo obtenido y lo esperado, cada uno en su línea (RF5)
                w(f"  {MARCA[l.veredicto]} {l.parametro}")
                lineas.extend(_envolver(l.obtenido, 20, "          Obtenido: "))
                lineas.extend(_envolver(l.esperado, 20, "          Esperado: "))
            else:
                cabeza = f"  {MARCA[l.veredicto]} {l.parametro}: "
                if len(cabeza) + len(l.obtenido) <= ANCHO:
                    w(cabeza + l.obtenido)
                else:
                    w(cabeza.rstrip())
                    lineas.extend(_envolver(l.obtenido, 10))
            if _mostrar_motivo(l):
                lineas.extend(_envolver(l.motivo, 20, "          Motivo:   "))
        if c.notas:
            w("")
            w("  Notas:")
            for nota in c.notas:
                lineas.extend(_envolver(nota, 6, "    - "))
        if c.ofrecidos:
            w("")
            w("  Ofrecido por el cliente y no autorizado (solo informativo, no cambia el resultado):")
            for nombre, valores in c.ofrecidos:
                lineas.extend(_envolver(f"{nombre}: {valores}", 6, "    - "))

    seccion("LEYENDA")
    for v, texto in _leyenda(d):
        lineas.extend(_envolver(f"{v.texto.capitalize()}: {texto[0].lower()}{texto[1:]}", 10, f"  {MARCA[v]} "))
    w("")
    lineas.extend(_envolver(FRASE_PEOR, 2))
    w("")
    w("=" * ANCHO)
    w(f"Fin del informe · Auditor CCN-STIC-807 v{__version__}")
    return "\n".join(lineas) + "\n"


# ------------------------------------------------------------------ API pública
def generar(resultados: list[ResultadoConexion], perfil: Perfil, pcap: str, protocolo: str,
            nivel: str, fecha_evaluacion: date, ahora: datetime | None = None) -> str:
    """Informe en texto plano."""
    return _texto(_preparar(resultados, perfil, pcap, protocolo, nivel, fecha_evaluacion, ahora))
