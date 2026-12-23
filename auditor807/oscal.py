"""Resultados de la auditoría en OSCAL Assessment Results (JSON).

OSCAL (Open Security Controls Assessment Language) es el lenguaje del NIST para
expresar controles de seguridad y los resultados de evaluarlos. El modelo
Assessment Results recoge qué se ha observado (observations) y qué conclusión
se saca de cada requisito (findings), de modo que otras herramientas pueden
leer el resultado de la auditoría sin interpretar el informe de texto.

Correspondencia con el modelo de la aplicación:
- Cada conexión es un inventory-item: el servidor que se ha auditado.
- Cada parámetro evaluado genera una observation (lo negociado, con la captura
  como evidencia) y un finding (el veredicto frente al requisito del perfil).
- OSCAL solo distingue satisfied y not-satisfied. Los cuatro veredictos de la
  aplicación se conservan en la propiedad "veredicto", en un espacio de nombres
  propio, y el motivo del estado (pass, fail, other) los aproxima:
  CONFORME y CONFORME CON AVISO -> satisfied/pass,
  NO CONFORME -> not-satisfied/fail, INDETERMINADO -> not-satisfied/other.
- La captura y el perfil van en back-matter con su resumen SHA-256.

Aún no hay plan de evaluación en OSCAL (import-ap): se referencia el perfil XML
con los requisitos aplicados y se indica en remarks.
"""
from __future__ import annotations

import json
import uuid
from datetime import date, datetime
from pathlib import Path
from urllib.parse import quote

from . import __version__
from .evaluador import ofrecidos_no_autorizados
from .informe import NIVEL_LEGIBLE, limpiar, sha256_fichero
from .modelo import ResultadoConexion, Veredicto
from .perfiles import Perfil

OSCAL_VERSION = "1.1.2"
# Espacio de nombres de las propiedades propias de esta aplicación
NS = "https://github.com/AndresAlcantara/TFM-Master-de-Ciberseguridad/ns/oscal"

VEREDICTO_OSCAL = {
    Veredicto.CONFORME: ("satisfied", "pass", "conforme"),
    Veredicto.CONFORME_CON_AVISO: ("satisfied", "pass", "conforme-con-aviso"),
    Veredicto.INDETERMINADO: ("not-satisfied", "other", "indeterminado"),
    Veredicto.NO_CONFORME: ("not-satisfied", "fail", "no-conforme"),
}


def _uuid() -> str:
    return str(uuid.uuid4())


def _s(valor: object, maximo: int = 600) -> str:
    """Texto de una línea, sin caracteres de control ni espacios en los extremos,
    como exige el tipo string de OSCAL."""
    return limpiar(valor, maximo).strip()


def _props(*pares: tuple[str, object]) -> list[dict]:
    """Propiedades propias; se omiten las vacías (OSCAL no admite valores vacíos)."""
    salida = []
    for nombre, valor in pares:
        texto = _s(valor) if valor is not None else ""
        if texto:
            salida.append({"name": nombre, "ns": NS, "value": texto})
    return salida


def _con_props(objeto: dict, props: list[dict]) -> dict:
    if props:
        objeto["props"] = props
    return objeto


def _recurso(ruta: str | Path, titulo: str, descripcion: str) -> dict:
    nombre = Path(ruta).name
    return {
        "uuid": _uuid(),
        "title": _s(titulo),
        "description": _s(descripcion),
        "rlinks": [{"href": quote(nombre),
                    "hashes": [{"algorithm": "SHA-256", "value": sha256_fichero(ruta)}]}],
    }


def generar_oscal(resultados: list[ResultadoConexion], perfil: Perfil, pcap: str, protocolo: str,
                  nivel: str, fecha_evaluacion: date, ahora: datetime | None = None) -> str:
    """Devuelve el documento OSCAL Assessment Results como texto JSON."""
    ahora = (ahora or datetime.now()).astimezone()
    marca = ahora.isoformat(timespec="seconds")
    captura = _recurso(pcap, f"Captura {Path(pcap).name}", "Captura de tráfico analizada (evidencia)")
    recurso_perfil = _recurso(perfil.ruta, f"Perfil {Path(perfil.ruta).name}",
                              f"Requisitos de {perfil.guia} ed. {perfil.edicion_guia}, "
                              f"versión {perfil.version_perfil} del perfil")
    nombre_captura = _s(Path(pcap).name)
    nivel_legible = NIVEL_LEGIBLE.get(nivel, nivel)

    inventario: list[dict] = []
    observaciones: list[dict] = []
    hallazgos: list[dict] = []

    def observar(titulo: str, descripcion: str, sujeto: list[dict], evidencia: list[dict],
                 props: list[dict]) -> str:
        id_obs = _uuid()
        observaciones.append(_con_props({
            "uuid": id_obs,
            "title": _s(titulo),
            "description": _s(descripcion, 2000),
            "methods": ["EXAMINE"],
            "subjects": sujeto,
            "relevant-evidence": evidencia,
            "collected": marca,
        }, props))
        return id_obs

    def concluir(titulo: str, descripcion: str, objetivo: str, veredicto: Veredicto,
                 id_obs: str, props: list[dict]) -> None:
        estado, razon, valor = VEREDICTO_OSCAL[veredicto]
        hallazgos.append(_con_props({
            "uuid": _uuid(),
            "title": _s(titulo),
            "description": _s(descripcion, 2000),
            "target": {"type": "objective-id", "target-id": objetivo,
                       "status": {"state": estado, "reason": razon}},
            "related-observations": [{"observation-uuid": id_obs}],
        }, _props(("veredicto", valor)) + props))

    for r in resultados:
        c = r.conexion
        id_inv = _uuid()
        inventario.append(_con_props({
            "uuid": id_inv,
            "description": _s(f"Servidor {protocolo.upper()} {c.servidor} (conexión {c.id} de la captura)"),
        }, _props(("conexion", c.id), ("cliente", c.cliente), ("servidor", c.servidor),
                  ("nombre-servidor", c.nombre_servidor),
                  ("veredicto-conexion", VEREDICTO_OSCAL[r.veredicto][2]))))
        sujeto = [{"subject-uuid": id_inv, "type": "inventory-item"}]
        evidencia = [{"href": f"#{captura['uuid']}",
                      "description": _s(f"Conexión {c.id} de la captura {nombre_captura}")}]

        for h in r.hallazgos:
            id_obs = observar(h.parametro, f"{h.parametro}: {h.obtenido}", sujeto, evidencia,
                              _props(("parametro", h.parametro_id), ("obtenido", h.obtenido)))
            descripcion = h.detalle or f"{h.parametro}: {h.veredicto.texto.lower()}"
            concluir(f"{h.parametro}: {h.veredicto.texto}", descripcion,
                     f"{protocolo}-{h.parametro_id or 'parametro'}", h.veredicto, id_obs,
                     _props(("esperado", h.esperado), ("motivo", h.detalle)))

        if not c.completa:
            id_obs = observar("Negociación", "La negociación no aparece completa en la captura",
                              sujeto, evidencia, _props(("parametro", "negociacion")))
            concluir("Negociación: INDETERMINADO",
                     "No se puede evaluar la configuración: la negociación no está completa en la captura",
                     f"{protocolo}-negociacion", Veredicto.INDETERMINADO, id_obs, [])

        for nota in c.notas:
            observar("Nota", nota, sujeto, evidencia, _props(("tipo", "nota")))

        for param_id, valores in ofrecidos_no_autorizados(c, perfil).items():
            observar(f"Ofrecido por el cliente y no autorizado: {perfil.nombre_parametro(param_id)}",
                     "Solo informativo, no cambia el resultado: " + ", ".join(valores),
                     sujeto, evidencia, _props(("tipo", "ofrecido-no-autorizado"), ("parametro", param_id)))

    global_ = Veredicto.peor(r.veredicto for r in resultados) if resultados else Veredicto.INDETERMINADO
    n = len(resultados)
    resultado = _con_props({
        "uuid": _uuid(),
        "title": _s(f"Auditoría {protocolo.upper()} de {nombre_captura} según {perfil.guia}"),
        "description": _s(
            f"Comparación de los parámetros criptográficos negociados en {n} "
            f"conexi{'ones' if n != 1 else 'ón'} {protocolo.upper()} con el perfil "
            f"{Path(perfil.ruta).name}, para un sistema de categoría {nivel_legible} del ENS, "
            f"evaluado a {fecha_evaluacion:%d/%m/%Y}. Resultado global: {global_.texto}.", 2000),
        "start": marca,
        "end": marca,
    }, _props(("protocolo", protocolo), ("categoria-ens", nivel_legible),
              ("fecha-evaluacion", fecha_evaluacion.isoformat()),
              ("resultado-global", VEREDICTO_OSCAL[global_][2]),
              ("conexiones", str(n))))
    if inventario:
        resultado["local-definitions"] = {"inventory-items": inventario}
    resultado["reviewed-controls"] = {
        "description": _s(f"Requisitos del perfil {Path(perfil.ruta).name} ({perfil.guia} ed. "
                          f"{perfil.edicion_guia}) aplicables a lo negociado"),
        "control-selections": [{"include-all": {}}],
    }
    if observaciones:
        resultado["observations"] = observaciones
    if hallazgos:
        resultado["findings"] = hallazgos

    documento = {"assessment-results": {
        "uuid": _uuid(),
        "metadata": _con_props({
            "title": _s(f"Resultados de auditoría CCN-STIC-807: {nombre_captura}"),
            "last-modified": marca,
            "version": __version__,
            "oscal-version": OSCAL_VERSION,
        }, _props(("herramienta", f"Auditor CCN-STIC-807 v{__version__}"))),
        "import-ap": {
            "href": f"#{recurso_perfil['uuid']}",
            "remarks": "No se dispone de un plan de evaluación en OSCAL: se referencia el perfil "
                       "con los requisitos aplicados.",
        },
        "results": [resultado],
        "back-matter": {"resources": [captura, recurso_perfil]},
    }}
    return json.dumps(documento, ensure_ascii=False, indent=2) + "\n"
