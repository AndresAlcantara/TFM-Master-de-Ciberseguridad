"""Carga y validación de los perfiles de cumplimiento en XML.

El perfil es una entrada no confiable: se limita su tamaño, se rechazan
DOCTYPE y entidades (XXE, "billion laughs") y se valida su estructura antes
de usarlo.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

try:  # defusedxml es la opción preferida si está instalada
    from defusedxml import ElementTree as ET  # type: ignore
    _DEFUSED = True
except ImportError:  # pragma: no cover - depende del entorno
    import xml.etree.ElementTree as ET
    _DEFUSED = False

NS = "urn:tfm:ccn-stic-807:perfil:0.1"
TAMANO_MAXIMO = 1024 * 1024  # 1 MiB
CATEGORIAS = {"R", "L", "NA"}
PROTOCOLOS = {"tls", "ssh", "ipsec"}
_HEX = re.compile(r"^0x[0-9a-fA-F]{1,8}$")


class ErrorPerfil(Exception):
    """El perfil no se puede usar (formato inválido o inseguro)."""


def normalizar_valor(valor: str) -> str:
    """Normaliza identificadores: '0x1302', '0x01302' y '4866' -> '0x1302'.

    Los nombres de texto (algoritmos SSH) se devuelven sin espacios.
    """
    v = valor.strip()
    if _HEX.match(v):
        return f"0x{int(v, 16):04X}"
    if v.isdigit():
        return f"0x{int(v):04X}"
    return v


@dataclass(frozen=True)
class Mecanismo:
    valor: str
    nombre: str
    categoria: str
    admite_alta: bool = True
    requiere_extension: str | None = None
    modulo_minimo: int | None = None
    # (parámetro, categoría): p. ej. ("mac", "R") -> el MAC negociado debe ser R
    requiere_categoria: tuple[str, str] | None = None


@dataclass
class Parametro:
    id: str
    nombre: str
    referencia: str
    mecanismos: dict[str, Mecanismo] = field(default_factory=dict)


@dataclass
class Ambito:
    si: str
    igual: str
    parametros: dict[str, Parametro] = field(default_factory=dict)


@dataclass
class Perfil:
    protocolo: str
    version_perfil: str
    guia: str
    edicion_guia: str
    ruta: str
    descripcion: str = ""
    fecha_limite_alta: date | None = None
    parametros: dict[str, Parametro] = field(default_factory=dict)
    ambitos: list[Ambito] = field(default_factory=list)

    def nombre_parametro(self, param_id: str) -> str:
        """Nombre legible de un parámetro (busca también en los ámbitos)."""
        for param in [*self.parametros.values(), *(p for a in self.ambitos for p in a.parametros.values())]:
            if param.id == param_id:
                return param.nombre
        return param_id

    def parametros_aplicables(self, negociado: dict[str, list[str]]) -> list[Parametro]:
        """Parámetros globales más los de los ámbitos cuya condición se cumple."""
        aplicables = list(self.parametros.values())
        for ambito in self.ambitos:
            if ambito.igual in negociado.get(ambito.si, []):
                aplicables.extend(ambito.parametros.values())
        return aplicables


def _q(etiqueta: str) -> str:
    return f"{{{NS}}}{etiqueta}"


def _obligatorio(elem, atributo: str) -> str:
    valor = elem.get(atributo)
    if valor is None or not valor.strip():
        raise ErrorPerfil(f"Falta el atributo '{atributo}' en <{elem.tag.split('}')[-1]}>")
    return valor.strip()


def _leer_parametro(elem) -> Parametro:
    param = Parametro(
        id=_obligatorio(elem, "id"),
        nombre=_obligatorio(elem, "nombre"),
        referencia=elem.get("referencia", ""),
    )
    for m in elem.findall(_q("mecanismo")):
        categoria = _obligatorio(m, "categoria")
        if categoria not in CATEGORIAS:
            raise ErrorPerfil(f"Categoría desconocida '{categoria}' en el parámetro '{param.id}'")
        admite = m.get("admite-alta", "true").strip().lower()
        if admite not in {"true", "false", "1", "0"}:
            raise ErrorPerfil(f"Valor inválido de admite-alta: '{admite}'")
        ext = m.get("requiere-extension")
        modulo = m.get("modulo-minimo")
        if modulo is not None and not modulo.strip().isdigit():
            raise ErrorPerfil(f"modulo-minimo debe ser un número entero: '{modulo}'")
        req_cat = None
        if m.get("requiere-categoria"):
            partes = m.get("requiere-categoria").split(":")
            if len(partes) != 2 or partes[1] not in CATEGORIAS:
                raise ErrorPerfil("requiere-categoria debe tener la forma 'parametro:R|L|NA'")
            req_cat = (partes[0].strip(), partes[1])
        mec = Mecanismo(
            valor=normalizar_valor(_obligatorio(m, "valor")),
            nombre=_obligatorio(m, "nombre"),
            categoria=categoria,
            admite_alta=admite in {"true", "1"},
            requiere_extension=normalizar_valor(ext) if ext else None,
            modulo_minimo=int(modulo) if modulo is not None else None,
            requiere_categoria=req_cat,
        )
        if mec.valor in param.mecanismos:
            raise ErrorPerfil(f"Valor duplicado {mec.valor} en el parámetro '{param.id}'")
        param.mecanismos[mec.valor] = mec
    if not param.mecanismos:
        raise ErrorPerfil(f"El parámetro '{param.id}' no tiene mecanismos")
    return param


def _parsear_seguro(datos: bytes):
    if not _DEFUSED:
        # Sin defusedxml: se rechaza cualquier DTD, que es lo que permite XXE
        # y la expansión de entidades.
        cabecera = datos.upper()
        if b"<!DOCTYPE" in cabecera or b"<!ENTITY" in cabecera:
            raise ErrorPerfil("El perfil contiene DOCTYPE o ENTITY, no permitidos")
    try:
        return ET.fromstring(datos)
    except Exception as exc:  # ParseError o errores de defusedxml
        raise ErrorPerfil(f"XML inválido o no permitido: {exc}") from exc


def cargar_perfil(ruta: str | Path) -> Perfil:
    ruta = Path(ruta)
    if not ruta.is_file():
        raise ErrorPerfil(f"No existe el fichero de perfil: {ruta}")
    if ruta.stat().st_size > TAMANO_MAXIMO:
        raise ErrorPerfil("El perfil supera el tamaño máximo permitido (1 MiB)")
    raiz = _parsear_seguro(ruta.read_bytes())

    if raiz.tag != _q("perfil"):
        raise ErrorPerfil(f"Elemento raíz inesperado; se esperaba <perfil xmlns=\"{NS}\">")

    protocolo = _obligatorio(raiz, "protocolo")
    if protocolo not in PROTOCOLOS:
        raise ErrorPerfil(f"Protocolo desconocido en el perfil: '{protocolo}'")

    perfil = Perfil(
        protocolo=protocolo,
        version_perfil=_obligatorio(raiz, "version-perfil"),
        guia=_obligatorio(raiz, "guia"),
        edicion_guia=_obligatorio(raiz, "edicion-guia"),
        ruta=str(ruta),
    )
    desc = raiz.find(_q("descripcion"))
    if desc is not None and desc.text:
        perfil.descripcion = desc.text.strip()

    regla = raiz.find(_q("regla-alta"))
    if regla is not None:
        try:
            perfil.fecha_limite_alta = date.fromisoformat(_obligatorio(regla, "fecha-limite-heredados"))
        except ValueError as exc:
            raise ErrorPerfil(f"Fecha inválida en <regla-alta>: {exc}") from exc

    for elem in raiz.findall(_q("parametro")):
        p = _leer_parametro(elem)
        if p.id in perfil.parametros:
            raise ErrorPerfil(f"Parámetro duplicado: '{p.id}'")
        perfil.parametros[p.id] = p

    for elem in raiz.findall(_q("ambito")):
        ambito = Ambito(si=_obligatorio(elem, "si"), igual=normalizar_valor(_obligatorio(elem, "igual")))
        if ambito.si not in perfil.parametros:
            raise ErrorPerfil(f"El ámbito depende de un parámetro inexistente: '{ambito.si}'")
        for pe in elem.findall(_q("parametro")):
            p = _leer_parametro(pe)
            if p.id in ambito.parametros or p.id in perfil.parametros:
                raise ErrorPerfil(f"Parámetro duplicado en ámbito: '{p.id}'")
            ambito.parametros[p.id] = p
        perfil.ambitos.append(ambito)

    if not perfil.parametros:
        raise ErrorPerfil("El perfil no define ningún parámetro global")
    return perfil
