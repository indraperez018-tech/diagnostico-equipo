# Diagnóstico del equipo

Programa en Python que revisa el estado de una computadora con **Windows, macOS o Linux** y muestra el resultado en una ventana con estilo de terminal (tema oscuro tipo Visual Studio Code):

- **Amarillo** `[ REVISANDO ]`: la revisión está en curso
- **Verde** `[ OK ]`: todo bien
- **Naranja** `[ AVISO ]`: no es una falla, pero conviene revisarlo
- **Rojo** `[ ERROR ]`: se encontró un problema
- **Gris** `[ N/D ]`: esa revisión no está disponible en ese sistema

Al final aparece **"No se ha encontrado ningún problema. El dispositivo está en óptimas condiciones."** en verde, o **"Se han encontrado dos errores"** en rojo con la lista de cuáles son. El botón *Guardar reporte* crea un archivo `.txt` junto al programa (por ejemplo, en la memoria USB).

El programa **solo lee información**. Lo único que puede cambiar algo es el botón **Eliminar amenazas**, y siempre pregunta antes.

## Qué revisa

| Revisión | Windows | macOS | Linux |
|---|---|---|---|
| Sistema operativo | ✔ | ✔ | ✔ |
| Procesador (uso) | ✔ | ✔ | ✔ |
| Memoria RAM | ✔ | ✔ | ✔ |
| Espacio en disco | ✔ | ✔ | ✔ |
| Prueba de lectura/escritura del disco | ✔ | ✔ | ✔ |
| Salud del disco (SMART) | ✔ | ✔ | con `sudo` y smartmontools |
| Temperatura | como administrador | ✖ (Apple lo bloquea) | ✔ |
| Ventiladores | si el fabricante lo informa | ✖ | ✔ (si hay sensores) |
| Batería (carga y desgaste) | ✔ | ✔ | ✔ |
| Red e internet | ✔ | ✔ | ✔ |
| Puertos y dispositivos USB | ✔ | ✔ | ✔ |
| Controladores (drivers) con falla | ✔ | — | — |
| Tiempo encendido | ✔ | ✔ | ✔ |
| **Antivirus activo y actualizado** | ✔ Microsoft Defender u otro | ✔ XProtect, Gatekeeper, SIP | ✔ si hay ClamAV |
| **Firewall encendido** | ✔ | ✔ | ✔ (ufw / firewalld) |
| **Amenazas registradas** | ✔ (como administrador) | — | — |
| **Programas que inician solos** | ✔ | ✔ | ✔ |
| **Escaneo de virus** | ✔ Defender, escaneo rápido (como administrador) | con ClamAV | con ClamAV |
| **Teclado** (prueba física: presionar una tecla) | ✔ | ✔ | ✔ |
| **Ratón / touchpad** (prueba física: hacer clic) | ✔ | ✔ | ✔ |

> Nota: muchas computadoras (sobre todo Mac y laptops con Windows) no le informan al sistema la velocidad del ventilador ni la temperatura. Ningún programa normal puede leerlas ahí; en ese caso aparece como `N/D` y hay que revisarlo físicamente.

## Virus

El programa no trae un antivirus propio: usa el que ya tiene cada sistema, que es mucho más confiable.

- **Windows:** usa **Microsoft Defender**. El escaneo rápido tarda de 1 a 10 minutos y **necesita permisos de administrador**: clic derecho sobre el programa → *Ejecutar como administrador*, o el botón **Abrir como administrador** dentro de la ventana.
- **macOS:** Apple revisa los archivos automáticamente con XProtect, pero no permite escanear a pedido. Para eso instala ClamAV (`brew install clamav`).
- **Linux:** instala ClamAV (`sudo apt install clamav` y luego `sudo freshclam`). Revisa Descargas, Escritorio y archivos temporales.

Si encuentra virus, aparece el botón rojo **Eliminar amenazas** (Windows) o **Mover a cuarentena** (macOS/Linux). Antes de hacer algo te muestra la lista y pregunta. En macOS/Linux los archivos no se borran: se mueven a la carpeta `Cuarentena_diagnostico` y ya no se pueden abrir.

Para saltarte el escaneo, desmarca la casilla **Escanear virus**.

## Ejecutarlo desde Visual Studio Code

1. Instala [Python](https://www.python.org/downloads/) (en Windows marca la casilla *Add Python to PATH*).
2. Abre esta carpeta en Visual Studio Code (*Archivo → Abrir carpeta*).
3. Abre la terminal (*Terminal → Nueva terminal*) y escribe:
   ```
   pip install -r requirements.txt
   python diagnostico.py
   ```
   En macOS y Linux usa `pip3` y `python3`.

Modo solo texto (sin ventana): `python diagnostico.py --consola` (agrega `--sin-escaneo` para no escanear virus)

En Linux, si no abre la ventana, instala tkinter: `sudo apt install python3-tk`.

## Subirlo a GitHub

1. Crea un repositorio nuevo en [github.com/new](https://github.com/new) (por ejemplo `diagnostico-equipo`).
2. En la terminal de VS Code, dentro de esta carpeta:
   ```
   git init
   git add .
   git commit -m "Primera versión del diagnóstico"
   git branch -M main
   git remote add origin https://github.com/TU_USUARIO/diagnostico-equipo.git
   git push -u origin main
   ```
3. Al subirlo, GitHub crea **solo** los ejecutables para los tres sistemas (archivo `.github/workflows/compilar.yml`). Entra a la pestaña **Actions**, abre la última ejecución y descarga `Diagnostico-Windows`, `Diagnostico-macOS` y `Diagnostico-Linux` desde *Artifacts*.

## Llevarlo en una memoria USB

1. Formatea la USB en **exFAT** (la leen Windows, macOS y Linux).
2. Copia los tres ejecutables descargados de GitHub:
   - `Diagnostico.exe` → Windows
   - `Diagnostico.app` (dentro de `Diagnostico-macOS.tar.gz`) → macOS
   - `Diagnostico` (dentro de `Diagnostico-Linux.tar.gz`) → Linux
3. Conecta la USB y **haz doble clic** en el que corresponde al sistema.

Importante:
- **No se puede abrir solo al conectar la USB.** Windows, macOS y Linux bloquean eso desde hace años para evitar virus; siempre hay que dar doble clic.
- La computadora revisada **no necesita tener Python**: el ejecutable ya lo trae dentro.
- La primera vez, Windows puede mostrar "Windows protegió su PC" → *Más información → Ejecutar de todas formas*. En macOS: clic derecho sobre la app → *Abrir*. Esto pasa porque el programa no está firmado digitalmente.
- Si prefieres crear los ejecutables tú misma, usa `compilar_windows.bat` en Windows o `./compilar_mac_linux.sh` en macOS/Linux (cada ejecutable se tiene que crear en su propio sistema).

## Archivos

- `diagnostico.py`: el programa
- `requirements.txt`: librerías necesarias (`psutil`)
- `compilar_windows.bat`, `compilar_mac_linux.sh`: crean el ejecutable en tu computadora
- `.github/workflows/compilar.yml`: crea los ejecutables automáticamente en GitHub
