"""Motor de evaluación: compara cada conexión con el perfil.

Reglas (CCN-STIC-807):
- R  -> CONFORME.
- L  -> CONFORME CON AVISO (mecanismo heredado, no apto para configuración QR).
        En categoría ALTA solo se admite hasta la fecha límite del apartado 6 y
        si el mecanismo no está marcado con admite-alta="false".
- NA o ausente del perfil -> NO CONFORME.
- Parámetro que el perfil exige pero no se puede observar -> INDETERMINADO.
"""
from __future__ import annotations

from datetime import date, timedelta

from .modelo import Conexion, Hallazgo, ResultadoConexion, Veredicto
from .perfiles import Mecanismo, Parametro, Perfil

NIVELES = ("BASICA", "MEDIA", "ALTA")
_UN_DIA = timedelta(days=1)


def _describir(valor: str, mec: Mecanismo | None) -> str:
    if mec is None or mec.nombre.lower() == valor.lower():
        return mec.nombre if mec else valor
    return f"{mec.nombre} ({valor})"


def _esperado(param: Parametro, nivel: str, solo_r: bool) -> str:
    if solo_r:
        return f"mecanismo R según {param.referencia or 'el perfil'}"
    if nivel == "ALTA":
        return f"mecanismo R, o L admitido en ALTA, según {param.referencia or 'el perfil'}"
    return f"mecanismo autorizado (R o L) según {param.referencia or 'el perfil'}"


def _condiciones(mec: Mecanismo, param: Parametro, obtenido: str, conexion: Conexion,
                 aplicables: dict[str, Parametro]) -> Hallazgo | None:
    """Condiciones adicionales de un mecanismo. Devuelve un hallazgo si fallan."""
    if mec.requiere_extension and mec.requiere_extension not in conexion.extensiones_servidor:
        return Hallazgo(param.nombre, obtenido,
                        f"{mec.nombre} con la extensión {mec.requiere_extension}",
                        Veredicto.NO_CONFORME,
                        f"el servidor no ha negociado la extensión {mec.requiere_extension} que exige la guía")

    if mec.modulo_minimo is not None:
        # Tamaño observado del módulo: grupo DH, clave RSA del certificado, etc.
        bits = conexion.atributos.get(f"bits_{param.id}")
        esperado = f"{mec.nombre} con módulo de al menos {mec.modulo_minimo} bits"
        if bits is None:
            return Hallazgo(param.nombre, obtenido, esperado, Veredicto.INDETERMINADO,
                            "no se ha podido medir el tamaño del módulo en la captura")
        if bits < mec.modulo_minimo:
            return Hallazgo(param.nombre, obtenido, esperado,
                            Veredicto.NO_CONFORME, f"módulo de {bits} bits, inferior al mínimo")

    if mec.requiere_categoria:
        otro_id, categoria = mec.requiere_categoria
        otro = aplicables.get(otro_id)
        for v in conexion.negociado.get(otro_id, []):
            m2 = otro.mecanismos.get(v) if otro else None
            if m2 is None or m2.categoria != categoria:
                nombre_otro = otro.nombre if otro else otro_id
                return Hallazgo(param.nombre, f"{obtenido} + {v}",
                                f"{mec.nombre} + {nombre_otro} de categoría {categoria}",
                                Veredicto.NO_CONFORME,
                                f"con este mecanismo la guía exige {nombre_otro} de categoría {categoria}")
    return None


def evaluar_valor(param: Parametro, valor: str, conexion: Conexion, perfil: Perfil,
                  nivel: str, fecha: date, aplicables: dict[str, Parametro] | None = None) -> Hallazgo:
    mec = param.mecanismos.get(valor)
    obtenido = _describir(valor, mec)

    if mec is None or mec.categoria == "NA":
        motivo = "no figura entre los autorizados" if mec is None else "no autorizado por la guía"
        return Hallazgo(param.nombre, obtenido, _esperado(param, nivel, False),
                        Veredicto.NO_CONFORME, motivo)

    bits = conexion.atributos.get(f"bits_{param.id}")
    if mec.modulo_minimo is not None and bits is not None:
        obtenido = f"{obtenido} con módulo de {bits} bits"

    fallo = _condiciones(mec, param, obtenido, conexion, aplicables or {param.id: param})
    if fallo is not None:
        return fallo

    if mec.categoria == "R":
        return Hallazgo(param.nombre, obtenido, _esperado(param, nivel, False), Veredicto.CONFORME)

    # Categoría L (heredado)
    if nivel != "ALTA":
        return Hallazgo(param.nombre, obtenido, _esperado(param, nivel, False),
                        Veredicto.CONFORME_CON_AVISO,
                        "mecanismo heredado (L): autorizado, pero no apto para una configuración QR")

    limite = perfil.fecha_limite_alta
    if limite is None or fecha > limite:
        detalle = ("en categoría ALTA solo se admiten mecanismos R"
                   + (f" desde el {limite + _UN_DIA:%d/%m/%Y}" if limite else ""))
        return Hallazgo(param.nombre, obtenido, _esperado(param, nivel, True),
                        Veredicto.NO_CONFORME, detalle)
    if not mec.admite_alta:
        return Hallazgo(param.nombre, obtenido, _esperado(param, nivel, False),
                        Veredicto.NO_CONFORME,
                        "mecanismo L no admitido en categoría ALTA ni siquiera de forma temporal")
    return Hallazgo(param.nombre, obtenido, _esperado(param, nivel, False),
                    Veredicto.CONFORME_CON_AVISO,
                    f"mecanismo L admitido en ALTA solo hasta el {limite:%d/%m/%Y} (apartado 6)")


def evaluar_conexion(conexion: Conexion, perfil: Perfil, nivel: str, fecha: date) -> ResultadoConexion:
    if nivel not in NIVELES:
        raise ValueError(f"Nivel ENS desconocido: {nivel}")
    hallazgos: list[Hallazgo] = []
    if conexion.negociado:
        lista = perfil.parametros_aplicables(conexion.negociado)
        aplicables = {p.id: p for p in lista}
        for param in lista:
            if param.id not in conexion.negociado:
                hallazgos.append(Hallazgo(param.nombre, "no observable en la captura",
                                          _esperado(param, nivel, False), Veredicto.INDETERMINADO,
                                          parametro_id=param.id))
                continue
            for valor in conexion.negociado[param.id]:  # lista vacía = no aplica
                h = evaluar_valor(param, valor, conexion, perfil, nivel, fecha, aplicables)
                h.parametro_id = param.id
                hallazgos.append(h)
    return ResultadoConexion(conexion, hallazgos)


def ofrecidos_no_autorizados(conexion: Conexion, perfil: Perfil) -> dict[str, list[str]]:
    """Valores que ofrece el cliente y que no están autorizados en ningún ámbito.

    Es solo informativo: no cambia el veredicto, que depende de lo negociado.
    """
    autorizados: dict[str, dict[str, str]] = {}
    todos = list(perfil.parametros.values()) + [p for a in perfil.ambitos for p in a.parametros.values()]
    for param in todos:
        destino = autorizados.setdefault(param.id, {})
        for valor, mec in param.mecanismos.items():
            if mec.categoria in ("R", "L"):
                destino[valor] = mec.nombre

    # Los nombres se buscan por parámetro: el mismo código significa cosas
    # distintas según el parámetro (0x0303 es TLS 1.2 como versión y
    # ecdsa_sha224 como firma).
    nombres: dict[str, dict[str, str]] = {}
    for param in todos:
        destino = nombres.setdefault(param.id, {})
        for valor, mec in param.mecanismos.items():
            destino.setdefault(valor, mec.nombre)

    salida: dict[str, list[str]] = {}
    for param_id, valores in conexion.ofrecido.items():
        if param_id not in autorizados:
            continue
        propios = nombres.get(param_id, {})
        malos = [f"{propios[v]} ({v})" if v in propios and propios[v] != v else v
                 for v in valores if v not in autorizados[param_id]]
        if malos:
            salida[param_id] = malos
    return salida


def evaluar(conexiones: list[Conexion], perfil: Perfil, nivel: str,
            fecha: date | None = None) -> list[ResultadoConexion]:
    fecha = fecha or date.today()
    return [evaluar_conexion(c, perfil, nivel, fecha) for c in conexiones]
