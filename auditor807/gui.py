"""Interfaz gráfica de escritorio (tkinter, incluido en Python).

Se abre con doble clic en Auditor807.pyw o con:
    python -m auditor807.gui [captura.pcap]
Usa el mismo motor que la línea de comandos (auditoria.auditar).
"""
from __future__ import annotations

import queue
import sys
import threading
import tkinter as tk
from datetime import date, datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from . import __version__
from .auditoria import Auditoria, auditar, perfil_por_defecto
from .evaluador import NIVELES, ofrecidos_no_autorizados
from .extractores import EXTRACTORES
from .modelo import ResultadoConexion, Veredicto
from .perfiles import ErrorPerfil
from .tshark import ErrorTshark

# (color del texto, color de fondo) por veredicto
COLORES = {
    Veredicto.CONFORME: ("#14532d", "#dcfce7"),
    Veredicto.CONFORME_CON_AVISO: ("#713f12", "#fef3c7"),
    Veredicto.INDETERMINADO: ("#374151", "#e5e7eb"),
    Veredicto.NO_CONFORME: ("#7f1d1d", "#fee2e2"),
}
ETIQUETA_NOMBRE = {"tls": "SNI", "ssh": "Banner"}


def _nombre_parametro(perfil, param_id: str) -> str:
    """Nombre legible de un parámetro del perfil (busca también en los ámbitos)."""
    for param in list(perfil.parametros.values()) + [p for a in perfil.ambitos for p in a.parametros.values()]:
        if param.id == param_id:
            return param.nombre
    return param_id
NOMBRES_NIVEL = {"BASICA": "BÁSICA", "MEDIA": "MEDIA", "ALTA": "ALTA"}


def _activar_alta_resolucion() -> None:
    """Evita que Windows muestre la ventana borrosa en pantallas escaladas."""
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:  # pragma: no cover - depende de la versión de Windows
            pass


RECURSOS = Path(__file__).resolve().parent.parent / "recursos"
CAPTURAS = RECURSOS.parent / "capturas"  # capturas de prueba: carpeta inicial de «Examinar…»
ICONO = RECURSOS / "icono.png"
ICONO_WINDOWS = RECURSOS / "icono.ico"
ID_APLICACION = "UNIR.TFM.Auditor807"


def _identificar_en_windows() -> None:
    """Da a la aplicación un identificador propio en Windows.

    Sin él, Windows agrupa la ventana con pythonw.exe y la barra de tareas muestra
    el icono de Python en vez del de la aplicación. Debe llamarse antes de crear la ventana.
    """
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(ID_APLICACION)
        except Exception:  # pragma: no cover - depende de la versión de Windows
            pass


def _poner_icono(raiz: tk.Tk) -> None:
    """Icono de la ventana (y del Dock en macOS / barra de tareas en Windows)."""
    try:
        imagen = tk.PhotoImage(file=str(ICONO))
        raiz.iconphoto(True, imagen)
        raiz._icono = imagen  # evita que el recolector de basura la elimine
    except (tk.TclError, OSError):  # sin icono la aplicación funciona igual
        pass
    if sys.platform == "win32" and ICONO_WINDOWS.is_file():
        try:
            # El .ico trae cada tamaño dibujado aparte: se ve más nítido a 16 y 32 px
            raiz.iconbitmap(default=str(ICONO_WINDOWS))
        except tk.TclError:  # pragma: no cover
            pass
        # La ventana real de Windows solo existe cuando Tk la muestra: se espera a ese momento
        raiz.bind("<Map>", lambda evento: _icono_en_barra_de_tareas(raiz) if evento.widget is raiz else None,
                  add="+")


def _icono_en_barra_de_tareas(raiz: tk.Tk) -> None:
    """Asigna el icono a la propia ventana con WM_SETICON (solo Windows).

    Tk guarda el icono en la clase de la ventana (GCLP_HICON), pero la barra de tareas
    de Windows 11 no lo usa: si la ventana no tiene icono propio, enseña el de
    pythonw.exe. Por eso se cargan del .ico el tamaño pequeño y el grande y se envían
    a la ventana. Si algo falla, la aplicación sigue funcionando con el icono de Tk.
    """
    if sys.platform != "win32" or not ICONO_WINDOWS.is_file():
        return
    try:
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        user32.LoadImageW.restype = wintypes.HANDLE
        user32.LoadImageW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT,
                                      ctypes.c_int, ctypes.c_int, wintypes.UINT]
        user32.SendMessageW.restype = wintypes.LPARAM
        user32.SendMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        WM_SETICON, ICON_SMALL, ICON_BIG = 0x0080, 0, 1
        IMAGE_ICON, LR_LOADFROMFILE = 1, 0x0010
        SM_CXICON, SM_CXSMICON = 11, 49

        ventana = int(raiz.wm_frame(), 16)
        if getattr(raiz, "_ventana_con_icono", None) == ventana:
            return  # ya asignado (el evento se repite al restaurar la ventana)
        raiz._ventana_con_icono = ventana
        raiz._iconos_windows = []  # mantener los HICON vivos mientras exista la ventana
        for tipo, metrica in ((ICON_SMALL, SM_CXSMICON), (ICON_BIG, SM_CXICON)):
            lado = user32.GetSystemMetrics(metrica)
            icono = user32.LoadImageW(None, str(ICONO_WINDOWS), IMAGE_ICON, lado, lado, LR_LOADFROMFILE)
            if icono:
                user32.SendMessageW(ventana, WM_SETICON, tipo, icono)
                raiz._iconos_windows.append(icono)
    except Exception:  # pragma: no cover - depende de la versión de Windows
        pass


class Aplicacion(ttk.Frame):
    def __init__(self, raiz: tk.Tk, pcap_inicial: str | None = None):
        super().__init__(raiz, padding=12)
        self.raiz = raiz
        self.auditoria: Auditoria | None = None
        self.cola: queue.Queue = queue.Queue()
        self.perfil_personalizado: str | None = None

        raiz.title(f"Auditor CCN-STIC-807  v{__version__}")
        _poner_icono(raiz)
        raiz.geometry("1180x880")
        raiz.minsize(900, 700)
        self.grid(sticky="nsew")
        raiz.columnconfigure(0, weight=1)
        raiz.rowconfigure(0, weight=1)

        self._estilos()
        self._formulario()
        self._banda_resultado()
        self._tablas()
        self._botonera()

        if pcap_inicial:
            self.var_pcap.set(pcap_inicial)
        self.after(50, self._al_final)

    # ------------------------------------------------------------------ construcción
    def _estilos(self) -> None:
        estilo = ttk.Style()
        if "vista" in estilo.theme_names():
            estilo.theme_use("vista")
        estilo.configure("Titulo.TLabel", font=("Segoe UI", 14, "bold"))
        estilo.configure("Auditar.TButton", font=("Segoe UI", 11, "bold"), padding=(18, 6))
        estilo.configure("Treeview", rowheight=26, font=("Segoe UI", 10))
        estilo.configure("Treeview.Heading", font=("Segoe UI", 10, "bold"))

    def _formulario(self) -> None:
        ttk.Label(self, text="Auditoría de tráfico de red según la CCN-STIC-807",
                  style="Titulo.TLabel").grid(row=0, column=0, sticky="w", pady=(0, 8))

        marco = ttk.LabelFrame(self, text=" Datos de la auditoría ", padding=10)
        marco.grid(row=1, column=0, sticky="ew")
        marco.columnconfigure(1, weight=1)

        self.var_pcap = tk.StringVar()
        ttk.Label(marco, text="Captura (pcap / pcapng):").grid(row=0, column=0, sticky="w", pady=3)
        self.entrada_pcap = ttk.Entry(marco, textvariable=self.var_pcap)
        self.entrada_pcap.grid(row=0, column=1, columnspan=5, sticky="ew", padx=6)
        ttk.Button(marco, text="Examinar…", command=self._elegir_pcap).grid(row=0, column=6, sticky="ew")

        self.var_protocolo = tk.StringVar(value="TLS")
        self.var_nivel = tk.StringVar(value="MEDIA")
        self.var_fecha = tk.StringVar(value=date.today().isoformat())

        fila = ttk.Frame(marco)
        fila.grid(row=1, column=0, columnspan=7, sticky="w", pady=6)
        ttk.Label(fila, text="Protocolo:").pack(side="left")
        combo = ttk.Combobox(fila, textvariable=self.var_protocolo, width=8, state="readonly",
                             values=[p.upper() for p in sorted(EXTRACTORES)])
        combo.pack(side="left", padx=(6, 24))
        combo.bind("<<ComboboxSelected>>", lambda _e: self._actualizar_perfil())
        ttk.Label(fila, text="Categoría del sistema (ENS):").pack(side="left")
        ttk.Combobox(fila, textvariable=self.var_nivel, width=9, state="readonly",
                     values=list(NIVELES)).pack(side="left", padx=(6, 24))
        ttk.Label(fila, text="Fecha de evaluación (AAAA-MM-DD):").pack(side="left")
        ttk.Entry(fila, textvariable=self.var_fecha, width=12).pack(side="left", padx=6)

        self.var_perfil = tk.StringVar()
        ttk.Label(marco, text="Perfil XML:").grid(row=2, column=0, sticky="w", pady=3)
        self.entrada_perfil = ttk.Entry(marco, textvariable=self.var_perfil, state="readonly")
        self.entrada_perfil.grid(row=2, column=1, columnspan=4, sticky="ew", padx=6)
        ttk.Button(marco, text="Por defecto", command=self._perfil_defecto).grid(row=2, column=5, padx=(0, 6))
        ttk.Button(marco, text="Examinar…", command=self._elegir_perfil).grid(row=2, column=6, sticky="ew")
        self._actualizar_perfil()

        acciones = ttk.Frame(self)
        acciones.grid(row=2, column=0, sticky="ew", pady=10)
        self.boton_auditar = ttk.Button(acciones, text="▶  Auditar", style="Auditar.TButton",
                                        command=self._auditar)
        self.boton_auditar.pack(side="left")
        # La barra solo se muestra mientras se audita
        self.progreso = ttk.Progressbar(acciones, mode="indeterminate", length=160)
        self.var_estado = tk.StringVar(value="Elige una captura y pulsa Auditar.")
        self.etiqueta_estado = ttk.Label(acciones, textvariable=self.var_estado)
        self.etiqueta_estado.pack(side="left", padx=12)

    def _banda_resultado(self) -> None:
        self.banda = tk.Label(self, text="Sin resultados todavía", font=("Segoe UI", 13, "bold"),
                              anchor="w", padx=12, pady=8, bg="#f3f4f6", fg="#374151")
        self.banda.grid(row=3, column=0, sticky="ew")

    def _tabla(self, padre, columnas: list[tuple[str, str, int]], alto: int = 8) -> ttk.Treeview:
        marco = ttk.Frame(padre)
        marco.columnconfigure(0, weight=1)
        marco.rowconfigure(0, weight=1)
        tabla = ttk.Treeview(marco, columns=[c[0] for c in columnas], show="headings",
                             selectmode="browse", height=alto)
        for clave, titulo, ancho in columnas:
            tabla.heading(clave, text=titulo, anchor="w")
            tabla.column(clave, width=ancho, minwidth=60, anchor="w", stretch=True)
        barra = ttk.Scrollbar(marco, orient="vertical", command=tabla.yview)
        barra_h = ttk.Scrollbar(marco, orient="horizontal", command=tabla.xview)
        tabla.configure(yscrollcommand=barra.set, xscrollcommand=barra_h.set)
        tabla.grid(row=0, column=0, sticky="nsew")
        barra.grid(row=0, column=1, sticky="ns")
        barra_h.grid(row=1, column=0, sticky="ew")
        for v, (texto, fondo) in COLORES.items():
            tabla.tag_configure(v.name, foreground=texto, background=fondo)
        tabla.tag_configure("INFORMATIVO", foreground="#1e3a8a", background="#eff6ff")
        tabla.marco = marco  # type: ignore[attr-defined]
        return tabla

    def _tablas(self) -> None:
        panel = ttk.PanedWindow(self, orient="vertical")
        panel.grid(row=4, column=0, sticky="nsew", pady=(8, 0))
        self.rowconfigure(4, weight=1)
        self.columnconfigure(0, weight=1)

        arriba = ttk.LabelFrame(panel, text=" Conexiones ", padding=6)
        arriba.columnconfigure(0, weight=1)
        arriba.rowconfigure(0, weight=1)
        self.tabla_conexiones = self._tabla(arriba, [
            ("id", "#", 50), ("cliente", "Cliente", 190), ("servidor", "Servidor", 190),
            ("nombre", "Servidor (SNI / banner)", 300), ("resultado", "Resultado", 170),
        ], alto=4)
        self.tabla_conexiones.column("id", width=50, stretch=False)
        self.tabla_conexiones.marco.grid(row=0, column=0, sticky="nsew")
        self.tabla_conexiones.bind("<<TreeviewSelect>>", lambda _e: self._mostrar_detalle())
        panel.add(arriba, weight=0)

        abajo = ttk.LabelFrame(panel, text=" Detalle de la conexión seleccionada ", padding=6)
        abajo.columnconfigure(0, weight=1)
        abajo.rowconfigure(0, weight=1)
        self.tabla_hallazgos = self._tabla(abajo, [
            ("resultado", "Resultado", 150), ("parametro", "Parámetro", 200),
            ("obtenido", "Obtenido", 260), ("esperado", "Esperado", 330), ("motivo", "Motivo", 420),
        ], alto=7)
        self.tabla_hallazgos.marco.grid(row=0, column=0, sticky="nsew")
        self.tabla_hallazgos.bind("<<TreeviewSelect>>", lambda _e: self._mostrar_hallazgo())
        self.var_hallazgo = tk.StringVar(value="Selecciona una fila para ver el detalle completo.")
        ttk.Label(abajo, textvariable=self.var_hallazgo, wraplength=1100, justify="left").grid(
            row=2, column=0, sticky="w", pady=(6, 0))
        self.var_notas = tk.StringVar()
        ttk.Label(abajo, textvariable=self.var_notas, wraplength=1100, justify="left",
                  foreground="#4b5563").grid(row=1, column=0, sticky="w", pady=(6, 0))
        panel.add(abajo, weight=1)

    def _botonera(self) -> None:
        barra = ttk.Frame(self)
        barra.grid(row=5, column=0, sticky="ew", pady=(10, 0))
        self.boton_ver = ttk.Button(barra, text="Ver informe completo", command=self._ver_informe,
                                    state="disabled")
        self.boton_ver.pack(side="left")
        self.boton_guardar = ttk.Button(barra, text="Guardar informe…", command=self._guardar_informe,
                                        state="disabled")
        self.boton_guardar.pack(side="left", padx=8)

    # ------------------------------------------------------------------ acciones
    def _al_final(self) -> None:
        """En rutas largas, deja visible el nombre del fichero (el final)."""
        for entrada in (getattr(self, "entrada_pcap", None), getattr(self, "entrada_perfil", None)):
            if entrada is not None:
                entrada.xview_moveto(1.0)

    def _mostrar_hallazgo(self) -> None:
        seleccion = self.tabla_hallazgos.selection()
        if not seleccion:
            return
        resultado, parametro, obtenido, esperado, motivo = self.tabla_hallazgos.item(seleccion[0], "values")
        texto = f"{parametro}: {resultado}\n   Obtenido: {obtenido}\n   Esperado: {esperado}"
        if motivo:
            texto += f"\n   Motivo: {motivo}"
        self.var_hallazgo.set(texto)

    def _protocolo(self) -> str:
        return self.var_protocolo.get().lower()

    def _actualizar_perfil(self) -> None:
        if not self.perfil_personalizado:
            self.var_perfil.set(str(perfil_por_defecto(self._protocolo())))
            self._al_final()

    def _perfil_defecto(self) -> None:
        self.perfil_personalizado = None
        self._actualizar_perfil()

    def _elegir_pcap(self) -> None:
        ruta = filedialog.askopenfilename(
            title="Elige la captura de tráfico", initialdir=str(CAPTURAS) if CAPTURAS.is_dir() else None,
            filetypes=[("Capturas de red", "*.pcap *.pcapng *.cap"), ("Todos los ficheros", "*.*")])
        if ruta:
            self.var_pcap.set(ruta)
            self._al_final()

    def _elegir_perfil(self) -> None:
        ruta = filedialog.askopenfilename(
            title="Elige el perfil XML", initialdir=str(perfil_por_defecto("tls").parent),
            filetypes=[("Perfiles XML", "*.xml"), ("Todos los ficheros", "*.*")])
        if ruta:
            self.perfil_personalizado = ruta
            self.var_perfil.set(ruta)
            self._al_final()

    def _auditar(self) -> None:
        pcap = self.var_pcap.get().strip().strip('"')
        if not pcap:
            messagebox.showwarning("Falta la captura", "Elige primero un fichero de captura.")
            return
        if not Path(pcap).is_file():
            messagebox.showerror("Captura no encontrada", f"No existe el fichero:\n{pcap}")
            return
        try:
            fecha = date.fromisoformat(self.var_fecha.get().strip())
        except ValueError:
            messagebox.showerror("Fecha no válida", "Escribe la fecha con el formato AAAA-MM-DD.")
            return

        argumentos = (pcap, self._protocolo(), self.var_nivel.get(), fecha, self.var_perfil.get())
        self.boton_auditar.configure(state="disabled")
        self.progreso.pack(side="left", padx=(12, 0), before=self.etiqueta_estado)
        self.progreso.start(12)
        self.var_estado.set("Analizando la captura con tshark…")
        threading.Thread(target=self._trabajo, args=argumentos, daemon=True).start()
        self.after(100, self._esperar_resultado)

    def _trabajo(self, pcap, protocolo, nivel, fecha, perfil) -> None:
        try:
            self.cola.put(("ok", auditar(pcap, protocolo, nivel, fecha, perfil)))
        except (ErrorPerfil, ErrorTshark) as exc:
            self.cola.put(("error", str(exc)))
        except Exception as exc:  # cualquier fallo inesperado se muestra, no cierra la ventana
            self.cola.put(("error", f"Error inesperado: {type(exc).__name__}: {exc}"))

    def _esperar_resultado(self) -> None:
        try:
            tipo, dato = self.cola.get_nowait()
        except queue.Empty:
            self.after(100, self._esperar_resultado)
            return
        self.progreso.stop()
        self.progreso.pack_forget()
        self.boton_auditar.configure(state="normal")
        if tipo == "error":
            self.var_estado.set("La auditoría no se ha podido completar.")
            messagebox.showerror("No se ha podido auditar", dato)
            return
        self.mostrar(dato)

    def mostrar(self, a: Auditoria) -> None:
        self.auditoria = a
        g = a.veredicto_global
        texto, fondo = COLORES[g]
        n = len(a.resultados)
        if n == 0:
            resumen = f"No hay tráfico {a.protocolo.upper()} en la captura"
        else:
            resumen = f"{n} conexión{'es' if n != 1 else ''} {a.protocolo.upper()}"
        self.banda.configure(
            text=f"Resultado global: {g.texto}   ·   {resumen}   ·   categoría {NOMBRES_NIVEL[a.nivel]}"
                 f"   ·   evaluado a {a.fecha:%d/%m/%Y}",
            bg=fondo, fg=texto)
        self.var_estado.set(f"Auditoría terminada a las {datetime.now():%H:%M:%S}.")

        self.tabla_conexiones.delete(*self.tabla_conexiones.get_children())
        self.tabla_hallazgos.delete(*self.tabla_hallazgos.get_children())
        self.var_notas.set("")
        for i, r in enumerate(a.resultados):
            c = r.conexion
            self.tabla_conexiones.insert("", "end", iid=str(i), tags=(r.veredicto.name,), values=(
                c.id, c.cliente, c.servidor, c.nombre_servidor or "", r.veredicto.texto))
        if a.resultados:
            self.tabla_conexiones.selection_set("0")
            self.tabla_conexiones.focus("0")
        self.boton_ver.configure(state="normal")
        self.boton_guardar.configure(state="normal")

    def _mostrar_detalle(self) -> None:
        if not self.auditoria:
            return
        seleccion = self.tabla_conexiones.selection()
        if not seleccion:
            return
        r: ResultadoConexion = self.auditoria.resultados[int(seleccion[0])]
        self.tabla_hallazgos.delete(*self.tabla_hallazgos.get_children())
        for h in r.hallazgos:
            self.tabla_hallazgos.insert("", "end", tags=(h.veredicto.name,), values=(
                h.veredicto.texto, h.parametro, h.obtenido, h.esperado, h.detalle))
        notas = list(r.conexion.notas)
        if not r.hallazgos:
            # Sin negociación (p. ej. el servidor rechazó el handshake) no hay parámetros que
            # evaluar: se explica en la tabla en vez de dejarla vacía.
            motivo = " ".join(notas) or "No hay parámetros negociados que evaluar."
            self.tabla_hallazgos.insert("", "end", tags=(r.veredicto.name,), values=(
                r.veredicto.texto, "Negociación", "no observada en la captura",
                "negociación completa entre cliente y servidor", motivo))
            notas = []  # ya están en la tabla
        perfil = self.auditoria.perfil
        for param_id, valores in ofrecidos_no_autorizados(r.conexion, perfil).items():
            self.tabla_hallazgos.insert("", "end", tags=("INFORMATIVO",), values=(
                "Informativo", f"Ofrecido por el cliente: {_nombre_parametro(perfil, param_id)}",
                ", ".join(valores), "solo mecanismos autorizados (R o L)",
                "No cambia el veredicto, que depende de lo negociado, pero el cliente aceptaría "
                "estos mecanismos si el servidor los eligiera."))
        self.var_notas.set("\n".join(f"• {n}" for n in notas))
        self.var_hallazgo.set("Selecciona una fila para ver el detalle completo.")

    def _ver_informe(self) -> None:
        if not self.auditoria:
            return
        ventana = tk.Toplevel(self.raiz)
        ventana.title(f"Informe — {Path(self.auditoria.pcap).name}")
        ventana.geometry("900x650")
        marco = ttk.Frame(ventana, padding=8)
        marco.pack(fill="both", expand=True)
        texto = tk.Text(marco, wrap="none", font=("Consolas", 10))
        barra_v = ttk.Scrollbar(marco, orient="vertical", command=texto.yview)
        barra_h = ttk.Scrollbar(marco, orient="horizontal", command=texto.xview)
        texto.configure(yscrollcommand=barra_v.set, xscrollcommand=barra_h.set)
        texto.grid(row=0, column=0, sticky="nsew")
        barra_v.grid(row=0, column=1, sticky="ns")
        barra_h.grid(row=1, column=0, sticky="ew")
        marco.columnconfigure(0, weight=1)
        marco.rowconfigure(0, weight=1)
        texto.insert("1.0", self.auditoria.informe)
        texto.configure(state="disabled")
        ttk.Button(marco, text="Guardar informe…", command=self._guardar_informe).grid(
            row=2, column=0, sticky="w", pady=(8, 0))

    def _guardar_informe(self) -> None:
        if not self.auditoria:
            return
        a = self.auditoria
        ruta = filedialog.asksaveasfilename(
            title="Guardar informe", defaultextension=".txt",
            initialfile=f"informe_{a.protocolo}_{Path(a.pcap).stem}_{datetime.now():%Y%m%d_%H%M%S}.txt",
            filetypes=[("Informe de texto (.txt)", "*.txt"), ("OSCAL Assessment Results (.json)", "*.json")])
        if not ruta:
            return
        # El formato se decide por la extensión elegida
        contenido = a.informe_oscal if Path(ruta).suffix.lower() == ".json" else a.informe
        try:
            Path(ruta).write_text(contenido, encoding="utf-8")
        except OSError as exc:
            messagebox.showerror("No se ha podido guardar", str(exc))
            return
        self.var_estado.set(f"Informe guardado en {ruta}")


def main(argv: list[str] | None = None) -> None:
    argv = sys.argv[1:] if argv is None else argv
    _activar_alta_resolucion()
    _identificar_en_windows()
    raiz = tk.Tk()
    Aplicacion(raiz, argv[0] if argv else None)
    raiz.mainloop()


if __name__ == "__main__":
    main()
