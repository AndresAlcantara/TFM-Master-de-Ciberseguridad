# auditor807

Aplicación del TFM *Diseño y desarrollo de una aplicación para la auditoría de tráfico de red de acuerdo con los requisitos de la guía CCN-STIC-807* (UNIR, Máster en Ciberseguridad).

Lee una captura PCAP/PCAPNG, extrae los parámetros criptográficos negociados y los compara con un perfil XML basado en la CCN-STIC-807. El resultado se escribe en un informe `.txt` y, si se pide, también en [OSCAL Assessment Results](https://pages.nist.gov/OSCAL/) (JSON), para que lo lean otras herramientas.

**Estado:** TLS y SSH funcionando. IPsec pendiente. Los perfiles y el XSD son provisionales (v0.1).

## Requisitos

- Python 3.10 o superior (solo librería estándar).
- **tshark**, que viene con Wireshark: <https://www.wireshark.org/>. Se busca en el `PATH`, en `C:\Program Files\Wireshark\` o en la ruta indicada con `--tshark` o con la variable `TSHARK`.
- Opcional: `defusedxml` para leer el XML de forma más robusta. Sin esta librería, la aplicación rechaza cualquier perfil con DOCTYPE o ENTITY.

## Uso

### Interfaz gráfica (Windows)

Doble clic en **`Auditor807.pyw`**. En la ventana:

1. Pulsa **Examinar…** y elige la captura (`.pcap` o `.pcapng`).
2. Elige el **protocolo** (TLS o SSH), la **categoría ENS** del sistema y, si quieres, otra **fecha de evaluación** (por ejemplo, 2028-01-01 para ver qué pasa cuando vence el plazo del apartado 6).
3. Pulsa **Auditar**.

Arriba aparece el resultado global en color. Debajo están las conexiones encontradas y, para la conexión seleccionada, cada parámetro con lo obtenido, lo esperado y el motivo. **Ver informe completo** muestra el informe de texto y **Guardar informe…** guarda el .txt o los resultados en OSCAL (.json), según el tipo que se elija al guardar. Es el mismo informe que da la línea de comandos.

También se puede abrir con `python -m auditor807.gui [captura.pcap]`.

**Acceso directo con icono (Windows).** Un `.pyw` no puede llevar icono propio, así que para tenerlo en el Escritorio con el icono de la aplicación ejecuta una vez:

```
python herramientas\crear_acceso_directo.py [--menu-inicio]
```

Crea *Auditor 807* en el Escritorio (y en el menú Inicio con `--menu-inicio`). Usa el mismo Python con el que lo ejecutas y `recursos\icono.ico`. Si mueves la carpeta del proyecto, vuelve a ejecutarlo.

### Interfaz gráfica (macOS)

Doble clic en **`Auditor807.app`**, que debe quedarse dentro de la carpeta del proyecto. Usa el Python de `.venv/` si existe y busca tshark también en las rutas de Homebrew (`brew install wireshark`).

### Línea de comandos

```
python -m auditor807 --pcap captura.pcap --protocolo tls|ssh [--nivel BASICA|MEDIA|ALTA] [--fecha AAAA-MM-DD] [--perfil perfiles/tls.xml] [--salida informe.txt] [--oscal resultados.json]
```

| Código de salida | Significado |
|---|---|
| 0 | Conforme (con o sin avisos) |
| 1 | No conforme |
| 2 | Error (parámetros, perfil o captura) |
| 3 | Indeterminado (no hay tráfico o el handshake está incompleto) |

## Reglas de evaluación

| Categoría en el perfil | BÁSICA / MEDIA | ALTA hasta la fecha límite (31/12/2027) | ALTA después |
|---|---|---|---|
| R | Conforme | Conforme | Conforme |
| L | Conforme con aviso | Conforme con aviso, salvo si tiene `admite-alta="false"` | No conforme |
| NA o no está en el perfil | No conforme | No conforme | No conforme |

- El veredicto depende de lo **negociado**: ServerHello y, en TLS 1.2, ServerKeyExchange.
- En TLS 1.2 también se evalúa el certificado del servidor, que viaja en claro: tipo y tamaño de la clave (RSA o DSA de al menos 3072 bits, curvas de la Tabla 3-4) y algoritmo de firma (SHA-1 y MD5 no autorizadas). En TLS 1.3 va cifrado y el informe lo indica.
- Con DHE en TLS 1.2 el servidor envía el primo, no el nombre del grupo. La herramienta lo compara con los grupos estándar (ffdhe de la RFC 7919 y MODP de la RFC 3526), que calcula con la fórmula de cada RFC, y solo acepta los de la Tabla 4-3.
- Lo que ofrece el cliente y no está autorizado se recoge solo como información.
- En SSH, el algoritmo negociado de cada categoría es el primero de la lista del cliente que también ofrece el servidor (RFC 4253, apartado 7.1). Con cifrado AEAD (GCM) el MAC no se evalúa.
- Condiciones adicionales que admite el perfil: `requiere-extension` (TLS: CBC con encrypt_then_mac), `modulo-minimo` (SSH: group-exchange de al menos 3072 bits; TLS: clave RSA o DSA del certificado) y `requiere-categoria` (SSH: AES-CTR solo con un MAC de categoría R).
- `--fecha` permite simular, por ejemplo, cómo quedaría un sistema ALTA a partir de 2028.

## Estructura

```
auditor807/        código
  auditoria.py     motor común (lo usan la CLI y la interfaz)
  cli.py           línea de comandos
  gui.py           interfaz gráfica (tkinter)
  tshark.py        lectura del PCAP con tshark (JSON)
  extractores/     un extractor por protocolo -> objetos Conexion
  perfiles.py      carga y validación segura del perfil XML
  evaluador.py     reglas de cumplimiento
  x509.py          lectura mínima del certificado (DER) del servidor
  grupos_dh.py     reconocimiento de los grupos DH estándar por su primo
  informe.py       informe .txt
  oscal.py         resultados en OSCAL Assessment Results (JSON)
Auditor807.pyw     lanzador de la interfaz (doble clic, Windows)
Auditor807.app     lanzador de la interfaz (doble clic, macOS)
recursos/          icono de la aplicación (.png, .ico para Windows, .icns para macOS)
perfiles/          perfiles provisionales (tls.xml, ssh.xml)
esquema/perfil.xsd XSD provisional
capturas/          capturas de prueba por protocolo + esperados.json
herramientas/      generadores de capturas (TLS con openssl, SSH con el cliente OpenSSH),
                   del icono (generar_icono.swift, png_a_ico.py) y del acceso directo de Windows
tests/             pruebas (unittest)
```

## Pruebas

```
python -m unittest discover -s tests -t . -v
```

La prueba de extremo a extremo con las capturas solo se ejecuta si tshark está instalado.

Para regenerar las capturas (requiere OpenSSL 3.5 o superior, por ML-KEM):

```
python herramientas/generar_capturas_tls.py --openssl "C:\Program Files\Git\mingw64\bin\openssl.exe"
```

Las de SSH usan el cliente OpenSSH real (9.9 o superior) contra un servidor mínimo que solo hace la negociación en claro. El módulo GEX de estas capturas no es un primo real: solo tiene el tamaño pedido.

```
python herramientas/generar_capturas_ssh.py --ssh "C:\Program Files\Git\usr\bin\ssh.exe"
```
