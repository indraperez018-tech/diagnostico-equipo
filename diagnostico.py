#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Diagnóstico del equipo
======================
Revisa el estado de una computadora con Windows, macOS o Linux y muestra
los resultados en una ventana:

  * amarillo  -> se está revisando
  * verde     -> todo bien
  * naranja   -> aviso (no es falla, pero conviene revisarlo)
  * rojo      -> error encontrado
  * gris      -> esa revisión no está disponible en este sistema

Uso:
    python diagnostico.py            # ventana gráfica
    python diagnostico.py --consola  # solo texto en la terminal
    python diagnostico.py --consola --sin-escaneo  # sin escaneo de virus

Para que el escaneo de virus funcione en Windows, abre el programa como
administrador (clic derecho › Ejecutar como administrador).

El programa solo LEE información. Lo único que puede cambiar algo es el botón
«Eliminar amenazas», y siempre pregunta antes.
"""

from __future__ import annotations

import csv
import datetime
import glob
import io
import os
import platform
import queue
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

try:
    import psutil  # sensores, memoria, procesador, red
except ImportError:  # el programa funciona sin psutil, pero con menos revisiones
    psutil = None

VERSION = "1.0"
SISTEMA = platform.system()          # "Windows", "Darwin" (macOS) o "Linux"
ES_WINDOWS = SISTEMA == "Windows"
ES_MAC = SISTEMA == "Darwin"
ES_LINUX = SISTEMA == "Linux"

OK, AVISO, ERROR, OMITIDO = "ok", "aviso", "error", "omitido"
SIN_PSUTIL = "Falta la librería psutil (instálala con: pip install psutil)"
LIMITE_PRUEBA_FISICA = 25  # segundos para presionar una tecla o hacer clic
OMITIR = "__omitir__"
# Amenazas encontradas en el último escaneo: motor ("defender" o "clamav") y lista
AMENAZAS: dict = {"motor": None, "lista": []}


# ---------------------------------------------------------------------------
# Utilidades
# ---------------------------------------------------------------------------

def ejecutar(cmd: list[str], timeout: int = 20, con_errores: bool = False) -> str | None:
    """Ejecuta un comando del sistema y devuelve su salida, o None si falla."""
    opciones = {}
    if ES_WINDOWS:  # evita que parpadeen ventanas negras de consola
        opciones["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           errors="replace", **opciones)
        return r.stdout + (r.stderr if con_errores else "")
    except Exception:
        return None


def ejecutar_largo(cmd: list[str], limite: int, avance) -> tuple[int | None, str]:
    """Para comandos que tardan minutos (escaneo). Llama avance(segundos) cada segundo."""
    opciones = {}
    if ES_WINDOWS:
        opciones["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proceso = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   text=True, errors="replace", **opciones)
    except OSError:
        return None, ""
    salida: list[str] = []
    lector = threading.Thread(target=lambda: salida.append(proceso.stdout.read()), daemon=True)
    lector.start()
    inicio = time.time()
    while proceso.poll() is None:
        segundos = time.time() - inicio
        if segundos > limite:
            proceso.kill()
            return None, ""
        avance(int(segundos))
        time.sleep(1)
    lector.join(5)
    return proceso.returncode, "".join(salida)


def es_administrador() -> bool:
    if ES_WINDOWS:
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def reabrir_como_administrador() -> bool:
    """Windows: vuelve a abrir el programa pidiendo permisos de administrador."""
    try:
        import ctypes
        if getattr(sys, "frozen", False):
            exe, parametros = sys.executable, ""
        else:
            exe, parametros = sys.executable, f'"{os.path.abspath(__file__)}"'
        return ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, parametros, None, 1) > 32
    except Exception:
        return False


def powershell(script: str, timeout: int = 30) -> str | None:
    return ejecutar(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], timeout)


def leer_csv(texto: str | None) -> list[dict]:
    if not texto or not texto.strip():
        return []
    return list(csv.DictReader(io.StringIO(texto.strip())))


def leer_archivo(ruta: str) -> str | None:
    try:
        with open(ruta, encoding="utf-8", errors="replace") as f:
            return f.read().strip()
    except OSError:
        return None


def gb(b: float) -> str:
    return f"{b / 1024 ** 3:.1f} GB"


def descripcion_sistema() -> str:
    nombre = {"Darwin": "macOS"}.get(SISTEMA, SISTEMA)
    if ES_MAC:
        version = platform.mac_ver()[0]
    elif ES_WINDOWS:
        version = f"{platform.release()} (compilación {platform.version()})"
    else:
        version = platform.release()
        try:
            nombre = platform.freedesktop_os_release().get("PRETTY_NAME", nombre)
        except Exception:
            pass
    return f"{nombre} {version} · {platform.machine()}"


# ---------------------------------------------------------------------------
# Revisiones. Cada una devuelve (estado, detalle).
# ---------------------------------------------------------------------------

def revisar_sistema():
    return OK, f"{descripcion_sistema()} · equipo «{platform.node()}»"


def revisar_procesador():
    if not psutil:
        return OMITIDO, SIN_PSUTIL
    uso = psutil.cpu_percent(interval=2)
    detalle = f"Uso {uso:.0f}% · {psutil.cpu_count(logical=True)} núcleos"
    try:
        frec = psutil.cpu_freq()
        if frec and frec.current:
            detalle += f" · {frec.current / 1000:.2f} GHz"
    except Exception:
        pass
    if uso >= 90:
        return ERROR, detalle + " — el procesador está saturado"
    if uso >= 75:
        return AVISO, detalle + " — uso alto, cierra programas que no uses"
    return OK, detalle


def revisar_memoria():
    if not psutil:
        return OMITIDO, SIN_PSUTIL
    m = psutil.virtual_memory()
    detalle = f"{m.percent:.0f}% en uso de {gb(m.total)} (disponible {gb(m.available)})"
    if m.percent >= 92:
        return ERROR, detalle + " — memoria casi llena"
    if m.percent >= 80:
        return AVISO, detalle + " — memoria alta"
    return OK, detalle


def _particiones() -> list[str]:
    rutas = []
    if psutil:
        try:
            for p in psutil.disk_partitions(all=False):
                mp = p.mountpoint
                if ES_LINUX and (mp.startswith(("/snap", "/boot")) or p.fstype in ("squashfs", "tmpfs", "overlay")):
                    continue
                if ES_MAC and mp.startswith("/System/Volumes") and mp != "/System/Volumes/Data":
                    continue
                if ES_WINDOWS and ("cdrom" in p.opts or not p.fstype):
                    continue
                rutas.append(mp)
        except Exception:
            pass
    if not rutas:
        rutas = [os.environ.get("SystemDrive", "C:") + "\\"] if ES_WINDOWS else ["/"]
    # En macOS "/" y "/System/Volumes/Data" comparten el mismo espacio
    if ES_MAC and "/System/Volumes/Data" in rutas and "/" in rutas:
        rutas.remove("/")
    return list(dict.fromkeys(rutas))


def revisar_espacio():
    partes, estado = [], OK
    for ruta in _particiones():
        try:
            u = shutil.disk_usage(ruta)
        except OSError:
            continue
        if u.total < 1024 ** 3:  # particiones pequeñas de arranque/recuperación
            continue
        pct = u.used / u.total * 100
        nombre = {"/System/Volumes/Data": "Disco principal", "/": "Disco principal"}.get(ruta, ruta.rstrip("\\") or ruta)
        texto = f"{nombre} {pct:.0f}% lleno (libres {gb(u.free)})"
        if pct >= 95:
            estado = ERROR
            texto += " — casi sin espacio"
        elif pct >= 85:
            estado = AVISO if estado == OK else estado
            texto += " — poco espacio"
        partes.append(texto)
    if not partes:
        return OMITIDO, "No se pudo leer el espacio de los discos"
    return estado, " · ".join(partes)


def revisar_lectura_escritura():
    datos = os.urandom(8 * 1024 * 1024)  # 8 MB de datos aleatorios
    ruta = None
    try:
        fd, ruta = tempfile.mkstemp(prefix="diagnostico_")
        inicio = time.perf_counter()
        with os.fdopen(fd, "wb") as f:
            f.write(datos)
            f.flush()
            os.fsync(f.fileno())
        segundos = max(time.perf_counter() - inicio, 1e-6)
        with open(ruta, "rb") as f:
            leido = f.read()
        if leido != datos:
            return ERROR, "Los datos leídos no coinciden con los escritos — posible falla del disco"
        velocidad = 8 / segundos
        detalle = f"Prueba de 8 MB correcta · escritura ≈ {velocidad:.0f} MB/s"
        if velocidad < 5:
            return AVISO, detalle + " — el disco está muy lento"
        return OK, detalle
    except OSError as e:
        return ERROR, f"No se pudo escribir en el disco ({e.strerror or e})"
    finally:
        if ruta and os.path.exists(ruta):
            try:
                os.remove(ruta)
            except OSError:
                pass


def revisar_salud_disco():
    """Estado SMART: el aviso que da el propio disco cuando está fallando."""
    if ES_WINDOWS:
        salida = powershell("Get-PhysicalDisk | Select-Object FriendlyName,MediaType,HealthStatus "
                            "| ConvertTo-Csv -NoTypeInformation")
        filas = leer_csv(salida)
        if not filas:
            return OMITIDO, "Windows no entregó el estado de los discos"
        malos, buenos = [], []
        for f in filas:
            nombre = f.get("FriendlyName") or "Disco"
            salud = (f.get("HealthStatus") or "").strip()
            (buenos if salud.lower() in ("healthy", "0") else malos).append(f"{nombre} ({salud or 'desconocido'})")
        if malos:
            return ERROR, "Disco con problemas: " + ", ".join(malos) + " — respalda tu información"
        return OK, "En buen estado: " + ", ".join(buenos)

    if ES_MAC:
        lista = ejecutar(["diskutil", "list", "physical"]) or ""
        discos = [d for d, tipo in re.findall(r"^(/dev/disk\d+) \(([^)]*)\)", lista, re.M) if "internal" in tipo]
        estados = []
        for disco in discos:
            info = ejecutar(["diskutil", "info", disco]) or ""
            m = re.search(r"SMART Status:\s*(.+)", info)
            if m:
                estados.append((disco, m.group(1).strip()))
        validos = [(d, s) for d, s in estados if "not supported" not in s.lower()]
        if not validos:
            return OMITIDO, "El disco no informa su estado SMART"
        malos = [f"{d} ({s})" for d, s in validos if s.lower() != "verified"]
        if malos:
            return ERROR, "Disco con problemas: " + ", ".join(malos) + " — respalda tu información"
        return OK, "Estado SMART verificado: " + ", ".join(d for d, _ in validos)

    if ES_LINUX:
        if not shutil.which("smartctl") or not hasattr(os, "geteuid") or os.geteuid() != 0:
            return OMITIDO, "En Linux se necesita smartctl (paquete smartmontools) y ejecutar con sudo"
        discos = [d for d in os.listdir("/sys/block") if d.startswith(("sd", "nvme", "hd", "vd"))]
        malos, buenos = [], []
        for d in discos:
            salida = ejecutar(["smartctl", "-H", f"/dev/{d}"]) or ""
            if "PASSED" in salida or ": OK" in salida:
                buenos.append(d)
            elif "FAILED" in salida:
                malos.append(d)
        if malos:
            return ERROR, "Disco con problemas: " + ", ".join(malos) + " — respalda tu información"
        if buenos:
            return OK, "Estado SMART correcto: " + ", ".join(buenos)
        return OMITIDO, "Los discos no informan su estado SMART"

    return OMITIDO, "No disponible en este sistema"


def _temperaturas() -> list[tuple[str, float, float | None]]:
    """Lista de (sensor, °C actual, °C crítica)."""
    lecturas = []
    if psutil and hasattr(psutil, "sensors_temperatures"):
        try:
            for chip, sensores in psutil.sensors_temperatures().items():
                for s in sensores:
                    if s.current and 0 < s.current < 130:
                        lecturas.append((s.label or chip, float(s.current), s.critical))
        except Exception:
            pass
    if not lecturas and ES_WINDOWS:
        salida = powershell("Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature "
                            "-ErrorAction SilentlyContinue | ForEach-Object { $_.CurrentTemperature }")
        for valor in (salida or "").split():
            try:
                c = int(valor) / 10 - 273.15  # viene en décimas de kelvin
            except ValueError:
                continue
            if 0 < c < 130:
                lecturas.append(("Zona térmica", c, None))
    return lecturas


def revisar_temperatura():
    lecturas = _temperaturas()
    if not lecturas:
        if ES_MAC:
            return OMITIDO, "macOS no deja leer los sensores sin permisos de administrador"
        if ES_WINDOWS:
            return OMITIDO, "Windows no expone los sensores (prueba abrir el programa como administrador)"
        return OMITIDO, "No se encontraron sensores (instala el paquete lm-sensors)"
    sensor, maxima, critica = max(lecturas, key=lambda x: x[1])
    detalle = f"Máxima {maxima:.0f} °C ({sensor}) · {len(lecturas)} sensor(es)"
    if (critica and maxima >= critica) or maxima >= 95:
        return ERROR, detalle + " — sobrecalentamiento"
    if maxima >= 85:
        return AVISO, detalle + " — temperatura alta, revisa ventilación y polvo"
    return OK, detalle


def revisar_ventiladores():
    if psutil and hasattr(psutil, "sensors_fans"):
        try:
            ventiladores = [(s.label or chip, s.current)
                            for chip, lista in psutil.sensors_fans().items() for s in lista]
        except Exception:
            ventiladores = []
        if ventiladores:
            detalle = ", ".join(f"{n}: {rpm} RPM" for n, rpm in ventiladores)
            girando = [v for v in ventiladores if v[1] > 0]
            temps = _temperaturas()
            maxima = max((t[1] for t in temps), default=0)
            if not girando and maxima >= 70:
                return ERROR, detalle + f" — no gira y el equipo está a {maxima:.0f} °C"
            if not girando:
                return AVISO, detalle + " — detenido (puede ser normal con el equipo frío)"
            return OK, detalle
    if ES_WINDOWS:
        filas = leer_csv(powershell("Get-CimInstance Win32_Fan -ErrorAction SilentlyContinue "
                                    "| Select-Object Name,Status | ConvertTo-Csv -NoTypeInformation"))
        if filas:
            malos = [f.get("Name") or "Ventilador" for f in filas if (f.get("Status") or "OK") != "OK"]
            if malos:
                return ERROR, "Ventilador con falla: " + ", ".join(malos)
            return OK, f"{len(filas)} ventilador(es) en buen estado"
    return OMITIDO, ("El equipo no informa el ventilador al sistema; revísalo físicamente: "
                     "debe escucharse o sentirse aire al usar programas pesados")


def _salud_bateria() -> tuple[float | None, str | None]:
    """Devuelve (% de capacidad respecto a la original, condición)."""
    if ES_LINUX:
        base = "/sys/class/power_supply"
        for nombre in sorted(os.listdir(base)) if os.path.isdir(base) else []:
            if not nombre.startswith("BAT"):
                continue
            carpeta = os.path.join(base, nombre)
            for actual, diseno in (("energy_full", "energy_full_design"), ("charge_full", "charge_full_design")):
                a = leer_archivo(os.path.join(carpeta, actual))
                d = leer_archivo(os.path.join(carpeta, diseno))
                if a and d and a.isdigit() and d.isdigit() and int(d) > 0:
                    return int(a) / int(d) * 100, None
    if ES_MAC:
        salida = ejecutar(["system_profiler", "SPPowerDataType"], 30) or ""
        cap = re.search(r"Maximum Capacity:\s*(\d+)%", salida)
        cond = re.search(r"Condition:\s*(.+)", salida)
        return (float(cap.group(1)) if cap else None), (cond.group(1).strip() if cond else None)
    if ES_WINDOWS:
        ruta = os.path.join(tempfile.gettempdir(), "diagnostico_bateria.xml")
        ejecutar(["powercfg", "/batteryreport", "/xml", "/output", ruta], 30)
        texto = leer_archivo(ruta) or ""
        try:
            os.remove(ruta)
        except OSError:
            pass
        diseno = re.search(r"<DesignCapacity>(\d+)</DesignCapacity>", texto)
        actual = re.search(r"<FullChargeCapacity>(\d+)</FullChargeCapacity>", texto)
        if diseno and actual and int(diseno.group(1)) > 0:
            return int(actual.group(1)) / int(diseno.group(1)) * 100, None
    return None, None


def revisar_bateria():
    bateria = None
    if psutil:
        try:
            bateria = psutil.sensors_battery()
        except Exception:
            bateria = None
    salud, condicion = _salud_bateria()
    if bateria is None and salud is None and not condicion:
        return OMITIDO, "No se detectó batería (equipo de escritorio)"
    partes = []
    if bateria:
        partes.append(f"Carga {bateria.percent:.0f}% " + ("(conectado)" if bateria.power_plugged else "(usando batería)"))
    if salud is not None:
        partes.append(f"conserva {min(salud, 100):.0f}% de su capacidad original")
    if condicion:
        partes.append(f"estado: {condicion}")
    detalle = " · ".join(partes)
    if condicion and condicion.lower() not in ("normal", "good"):
        return ERROR, detalle + " — la batería requiere servicio"
    if salud is not None and salud < 50:
        return ERROR, detalle + " — batería muy desgastada, conviene reemplazarla"
    if salud is not None and salud < 75:
        return AVISO, detalle + " — batería desgastada"
    return OK, detalle


def revisar_red():
    adaptadores = []
    if psutil:
        try:
            for nombre, st in psutil.net_if_stats().items():
                if st.isup and not nombre.lower().startswith(("lo", "loopback")):
                    adaptadores.append(nombre)
        except Exception:
            pass
    internet = False
    for servidor in ("1.1.1.1", "8.8.8.8"):
        try:
            socket.create_connection((servidor, 53), timeout=3).close()
            internet = True
            break
        except OSError:
            pass
    dns = False
    try:
        socket.gethostbyname("www.google.com")
        dns = True
    except OSError:
        pass
    base = f"{len(adaptadores)} adaptador(es) de red activos" if psutil else "Red"
    if internet and dns:
        return OK, base + " · conexión a internet correcta"
    if internet:
        return AVISO, base + " · hay conexión pero el DNS no responde (las páginas no cargarán)"
    if adaptadores or not psutil:
        return AVISO, base + " · sin acceso a internet (revisa el WiFi, el cable o el módem)"
    return ERROR, "No hay ningún adaptador de red activo (WiFi o cable)"


def revisar_usb():
    if ES_WINDOWS:
        salida = powershell("Get-PnpDevice -PresentOnly -Class USB,HIDClass,Keyboard,Mouse "
                            "-ErrorAction SilentlyContinue | Select-Object Class,FriendlyName,Status "
                            "| ConvertTo-Csv -NoTypeInformation")
        filas = leer_csv(salida)
        if not filas:
            return OMITIDO, "Windows no entregó la lista de dispositivos USB"
        malos = [f.get("FriendlyName") or "Dispositivo" for f in filas if f.get("Status") in ("Error", "Degraded")]
        if malos:
            return ERROR, "Dispositivo(s) con falla: " + ", ".join(malos)
        return OK, f"{len(filas)} puertos, teclados, ratones y dispositivos USB funcionando"
    if ES_MAC:
        salida = (ejecutar(["system_profiler", "SPUSBDataType"], 30) or "") + \
                 (ejecutar(["system_profiler", "SPUSBHostDataType"], 30) or "")
        if not salida.strip():
            return OMITIDO, "macOS no entregó la información USB"
        n = salida.count("Product ID")
        return OK, f"{n} dispositivo(s) USB detectados" if n else "Puertos USB activos, sin dispositivos externos"
    if ES_LINUX:
        base = "/sys/bus/usb/devices"
        if not os.path.isdir(base):
            return OMITIDO, "No se encontró información USB"
        controladores = [d for d in os.listdir(base) if d.startswith("usb")]
        dispositivos = []
        for d in os.listdir(base):
            if ":" in d or d.startswith("usb"):
                continue
            nombre = leer_archivo(os.path.join(base, d, "product"))
            if nombre:
                dispositivos.append(nombre)
        detalle = f"{len(controladores)} controlador(es) USB · {len(dispositivos)} dispositivo(s)"
        if dispositivos:
            detalle += ": " + ", ".join(dispositivos[:4]) + ("…" if len(dispositivos) > 4 else "")
        if not controladores:
            return AVISO, "No se detectaron controladores USB"
        return OK, detalle
    return OMITIDO, "No disponible en este sistema"


def revisar_controladores():
    """Solo Windows: busca cualquier dispositivo con el signo de advertencia amarillo."""
    salida = powershell("Get-PnpDevice -PresentOnly -Status ERROR,DEGRADED -ErrorAction SilentlyContinue "
                        "| Select-Object Class,FriendlyName,Status | ConvertTo-Csv -NoTypeInformation")
    if salida is None:
        return OMITIDO, "No se pudo consultar el Administrador de dispositivos"
    filas = leer_csv(salida)
    if filas:
        nombres = [f"{f.get('FriendlyName') or 'Desconocido'} ({f.get('Class') or 'sin clase'})" for f in filas]
        return ERROR, "Sin controlador o con falla: " + ", ".join(nombres)
    return OK, "Todos los dispositivos tienen su controlador funcionando"


def revisar_encendido():
    if not psutil:
        return OMITIDO, SIN_PSUTIL
    segundos = time.time() - psutil.boot_time()
    dias, horas = int(segundos // 86400), int(segundos % 86400 // 3600)
    detalle = f"Encendido desde hace {dias} día(s) y {horas} hora(s)" if dias else f"Encendido desde hace {horas} hora(s)"
    if dias >= 14:
        return AVISO, detalle + " — conviene reiniciar el equipo"
    return OK, detalle


# ---------------------------------------------------------------------------
# Seguridad: antivirus, firewall, amenazas y escaneo de virus
# ---------------------------------------------------------------------------

def _mpcmdrun() -> str | None:
    """Ruta de la herramienta de línea de comandos de Microsoft Defender."""
    datos = os.environ.get("ProgramData", r"C:\ProgramData")
    rutas = sorted(glob.glob(os.path.join(datos, "Microsoft", "Windows Defender", "Platform", "*", "MpCmdRun.exe")),
                   reverse=True)
    rutas.append(os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Windows Defender", "MpCmdRun.exe"))
    return next((r for r in rutas if os.path.isfile(r)), None)


def _amenazas_activas_defender() -> list[str] | None:
    """Nombres de amenazas activas según Defender, o None si no hay permiso."""
    salida = powershell("try { Get-MpThreat -ErrorAction Stop | Where-Object { $_.IsActive } "
                        "| Select-Object ThreatName | ConvertTo-Csv -NoTypeInformation } catch { 'SIN_PERMISO' }", 60)
    if salida is None or "SIN_PERMISO" in salida:
        return None
    return [f.get("ThreatName") or "Amenaza" for f in leer_csv(salida)]


def revisar_antivirus():
    if ES_WINDOWS:
        filas = leer_csv(powershell("try { Get-MpComputerStatus -ErrorAction Stop | Select-Object AntivirusEnabled,"
                                    "RealTimeProtectionEnabled,AntivirusSignatureAge,QuickScanAge "
                                    "| ConvertTo-Csv -NoTypeInformation } catch { }"))
        otros = [n.strip() for n in (powershell(
            "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue "
            "| ForEach-Object { $_.displayName }") or "").splitlines()
            if n.strip() and "defender" not in n.lower()]
        if filas:
            f = filas[0]
            if f.get("AntivirusEnabled") == "True" and f.get("RealTimeProtectionEnabled") == "True":
                detalle = "Microsoft Defender activo · protección en tiempo real encendida"
                try:
                    ultimo = int(f.get("QuickScanAge") or -1)
                    if 0 <= ultimo < 10000:
                        detalle += f" · último escaneo hace {ultimo} día(s)"
                    edad = int(f.get("AntivirusSignatureAge") or 0)
                except ValueError:
                    edad = 0
                if edad >= 7:
                    return AVISO, detalle + f" — la base de virus tiene {edad} días sin actualizarse; conéctate a internet"
                return OK, detalle
        if otros:
            return OK, "Protegido por " + ", ".join(dict.fromkeys(otros))
        if filas:
            return ERROR, "Microsoft Defender está apagado y no hay otro antivirus — el equipo está desprotegido"
        return OMITIDO, "No se pudo consultar el antivirus"

    if ES_MAC:
        partes, estado = [], OK
        if os.path.isdir("/Library/Apple/System/Library/CoreServices/XProtect.bundle"):
            partes.append("XProtect (antivirus de Apple) presente")
        gatekeeper = (ejecutar(["spctl", "--status"], con_errores=True) or "").lower()
        if "enabled" in gatekeeper:
            partes.append("Gatekeeper activo")
        elif "disabled" in gatekeeper:
            estado = ERROR
            partes.append("Gatekeeper desactivado — se pueden abrir apps sin verificar")
        sip = (ejecutar(["csrutil", "status"], con_errores=True) or "").lower()
        if "disabled" in sip:
            estado = ERROR
            partes.append("protección del sistema (SIP) desactivada")
        elif "enabled" in sip:
            partes.append("protección del sistema (SIP) activa")
        if not partes:
            return OMITIDO, "No se pudo consultar la protección de macOS"
        return estado, " · ".join(partes)

    if shutil.which("clamscan"):
        return OK, "ClamAV instalado (se usará para el escaneo de virus)"
    return OMITIDO, "Linux no trae antivirus; para escanear instala ClamAV (sudo apt install clamav)"


def revisar_firewall():
    if ES_WINDOWS:
        filas = leer_csv(powershell("Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Csv -NoTypeInformation"))
        if not filas:
            return OMITIDO, "No se pudo consultar el firewall"
        redes = {"Domain": "dominio", "Private": "privada", "Public": "pública"}
        apagados = [redes.get(f.get("Name"), f.get("Name")) for f in filas if f.get("Enabled") != "True"]
        if len(apagados) == len(filas):
            return ERROR, "Firewall de Windows apagado en todas las redes"
        if apagados:
            return AVISO, "Firewall apagado en red " + ", ".join(apagados)
        return OK, "Firewall de Windows encendido en todas las redes"
    if ES_MAC:
        salida = (ejecutar(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"]) or "").lower()
        if "enabled" in salida:
            return OK, "Firewall de macOS encendido"
        if "disabled" in salida:
            return AVISO, "Firewall de macOS apagado (actívalo en Ajustes del Sistema › Red › Firewall)"
        return OMITIDO, "No se pudo consultar el firewall"
    if shutil.which("systemctl"):
        for servicio in ("ufw", "firewalld", "nftables"):
            if (ejecutar(["systemctl", "is-active", servicio]) or "").strip() == "active":
                return OK, f"Firewall activo ({servicio})"
        return AVISO, "No hay firewall activo (puedes activarlo con: sudo ufw enable)"
    return OMITIDO, "No se pudo consultar el firewall"


def revisar_amenazas_registradas():
    """Solo Windows: amenazas que Defender ya detectó y siguen activas."""
    activas = _amenazas_activas_defender()
    if activas is None:
        return OMITIDO, "Para ver el historial de amenazas abre el programa como administrador"
    if activas:
        AMENAZAS.update(motor="defender", lista=activas)
        return ERROR, "Amenaza(s) activa(s): " + ", ".join(activas)
    return OK, "Defender no tiene amenazas activas registradas"


def revisar_arranque():
    """Programas que se abren solos al encender: ahí suelen esconderse los virus."""
    nombres = []
    if ES_WINDOWS:
        nombres = [f.get("Name") for f in leer_csv(powershell(
            "Get-CimInstance Win32_StartupCommand | Select-Object Name | ConvertTo-Csv -NoTypeInformation")) if f.get("Name")]
    elif ES_MAC:
        for carpeta in ("~/Library/LaunchAgents", "/Library/LaunchAgents", "/Library/LaunchDaemons"):
            for archivo in glob.glob(os.path.join(os.path.expanduser(carpeta), "*.plist")):
                nombre = os.path.basename(archivo)[:-6]
                if not nombre.startswith("com.apple."):
                    nombres.append(nombre)
    else:
        nombres = [os.path.basename(a)[:-8] for a in glob.glob(os.path.expanduser("~/.config/autostart/*.desktop"))]
    nombres = list(dict.fromkeys(nombres))
    if not nombres:
        return OK, "Ningún programa extra se abre solo al encender"
    detalle = f"{len(nombres)} programa(s): " + ", ".join(nombres[:6]) + ("…" if len(nombres) > 6 else "")
    detalle += " (si no reconoces alguno, investígalo)"
    if len(nombres) > 20:
        return AVISO, detalle + " — son muchos, hacen lento el arranque"
    return OK, detalle


def escanear_virus(avance=lambda segundos: None):
    """Escaneo rápido con el antivirus del sistema. Puede tardar varios minutos."""
    AMENAZAS.update(motor=None, lista=[])
    if ES_WINDOWS:
        exe = _mpcmdrun()
        if not exe:
            return OMITIDO, "No se encontró Microsoft Defender (puede haber otro antivirus; úsalo para escanear)"
        if not es_administrador():
            return AVISO, "Para escanear virus abre el programa como administrador (botón «Abrir como administrador»)"
        codigo, salida = ejecutar_largo([exe, "-Scan", "-ScanType", "1"], 3600, avance)
        if codigo is None:
            return OMITIDO, "El escaneo no se pudo iniciar o tardó demasiado"
        activas = _amenazas_activas_defender() or []
        if activas:
            AMENAZAS.update(motor="defender", lista=activas)
            return ERROR, f"Se encontraron {len(activas)} amenaza(s): " + ", ".join(activas)
        if codigo == 0:
            return OK, "Escaneo rápido terminado: no se encontraron virus"
        if "found" in salida.lower() and "threat" in salida.lower():
            return AVISO, ("Defender encontró amenazas y ya las neutralizó "
                           "(detalles en Seguridad de Windows › Historial de protección)")
        return OMITIDO, f"El escaneo no se completó (código {codigo})"

    clamscan = shutil.which("clamscan")
    if not clamscan:
        if ES_MAC:
            return OMITIDO, ("macOS revisa los archivos solo con XProtect; para un escaneo a pedido "
                             "instala ClamAV (brew install clamav)")
        return OMITIDO, "Instala ClamAV para escanear: sudo apt install clamav y luego sudo freshclam"
    casa = os.path.expanduser("~")
    carpetas = [c for c in (os.path.join(casa, n) for n in ("Downloads", "Descargas", "Desktop", "Escritorio"))
                if os.path.isdir(c)] + [tempfile.gettempdir()]
    codigo, salida = ejecutar_largo([clamscan, "-r", "-i", "--no-summary", *carpetas], 3600, avance)
    infectados = []
    for linea in salida.splitlines():
        if linea.endswith(" FOUND") and ": " in linea:
            ruta, firma = linea[:-6].rsplit(": ", 1)
            infectados.append((ruta, firma))
    if infectados:
        AMENAZAS.update(motor="clamav", lista=[r for r, _ in infectados])
        return ERROR, f"Se encontró {len(infectados)} archivo(s) infectado(s): " + \
            ", ".join(f"{os.path.basename(r)} ({f})" for r, f in infectados[:5])
    if codigo == 0:
        return OK, "Sin virus en Descargas, Escritorio y archivos temporales"
    return OMITIDO, "ClamAV no pudo escanear (actualiza su base con: sudo freshclam)"


def eliminar_amenazas() -> tuple[bool, str]:
    """Elimina (Windows) o pone en cuarentena (macOS/Linux) lo encontrado en el escaneo."""
    if AMENAZAS["motor"] == "defender":
        powershell("Remove-MpThreat", 600)
        quedan = _amenazas_activas_defender()
        if quedan:
            return False, "No se pudieron eliminar: " + ", ".join(quedan)
        AMENAZAS.update(motor=None, lista=[])
        return True, "Microsoft Defender eliminó las amenazas"
    if AMENAZAS["motor"] == "clamav":
        destino = os.path.join(os.path.expanduser("~"), "Cuarentena_diagnostico")
        os.makedirs(destino, exist_ok=True)
        fallos = []
        for n, ruta in enumerate(AMENAZAS["lista"], 1):
            nuevo = os.path.join(destino, f"{n}_{os.path.basename(ruta)}.cuarentena")
            try:
                shutil.move(ruta, nuevo)
                os.chmod(nuevo, 0o400)  # ya no se puede ejecutar
            except OSError:
                fallos.append(ruta)
        if fallos:
            return False, "No se pudieron mover: " + ", ".join(fallos)
        AMENAZAS.update(motor=None, lista=[])
        return True, f"Archivos movidos a la cuarentena: {destino}"
    return True, "No hay amenazas pendientes"


def lista_revisiones(pruebas_fisicas: bool, escaneo: bool = True) -> list[tuple[str, object]]:
    revisiones = [
        ("Sistema operativo", revisar_sistema),
        ("Procesador (CPU)", revisar_procesador),
        ("Memoria RAM", revisar_memoria),
        ("Espacio en disco", revisar_espacio),
        ("Lectura y escritura del disco", revisar_lectura_escritura),
        ("Salud del disco (SMART)", revisar_salud_disco),
        ("Temperatura", revisar_temperatura),
        ("Ventiladores", revisar_ventiladores),
        ("Batería", revisar_bateria),
        ("Red e internet", revisar_red),
        ("Puertos y dispositivos USB", revisar_usb),
    ]
    if ES_WINDOWS:
        revisiones.append(("Controladores (drivers)", revisar_controladores))
    revisiones.append(("Tiempo encendido", revisar_encendido))
    if pruebas_fisicas:
        revisiones.append(("Teclado (prueba física)", "teclado"))
        revisiones.append(("Ratón o touchpad (prueba física)", "raton"))
    revisiones += [("Antivirus", revisar_antivirus), ("Firewall", revisar_firewall)]
    if ES_WINDOWS:
        revisiones.append(("Amenazas registradas", revisar_amenazas_registradas))
    revisiones.append(("Programas que inician solos", revisar_arranque))
    if escaneo:
        revisiones.append(("Escaneo de virus", "escaneo"))
    return revisiones


def correr_revision(funcion):
    try:
        return funcion()
    except Exception as e:  # una falla del programa no es una falla del equipo
        return OMITIDO, f"No se pudo revisar ({e.__class__.__name__})"


# ---------------------------------------------------------------------------
# Resumen y reporte
# ---------------------------------------------------------------------------

NUMEROS = ["cero", "un", "dos", "tres", "cuatro", "cinco", "seis", "siete", "ocho", "nueve", "diez"]
ETIQUETAS = {OK: "CORRECTO", AVISO: "AVISO", ERROR: "ERROR", OMITIDO: "NO DISPONIBLE"}


def contar(n: int, singular: str, plural: str) -> str:
    palabra = NUMEROS[n] if n < len(NUMEROS) else str(n)
    return f"{palabra} {singular if n == 1 else plural}"


def resumen(resultados) -> tuple[str, str, list[str]]:
    """Devuelve (estado_general, titulo, lineas_de_detalle)."""
    errores = [(n, d) for n, e, d in resultados if e == ERROR]
    avisos = [(n, d) for n, e, d in resultados if e == AVISO]
    omitidos = [n for n, e, _ in resultados if e == OMITIDO]
    lineas = [f"• {n}: {d}" for n, d in errores] + [f"• Aviso — {n}: {d}" for n, d in avisos]
    if errores:
        verbo = "Se ha encontrado" if len(errores) == 1 else "Se han encontrado"
        titulo = f"{verbo} {contar(len(errores), 'error', 'errores')}"
        if avisos:
            titulo += f" y {contar(len(avisos), 'aviso', 'avisos')}"
        estado = ERROR
    elif avisos:
        titulo = f"No se encontraron errores, pero hay {contar(len(avisos), 'aviso', 'avisos')}"
        estado = AVISO
    else:
        titulo = "No se ha encontrado ningún problema.\nEl dispositivo está en óptimas condiciones."
        estado = OK
    if omitidos:
        lineas.append(f"({len(omitidos)} revisión(es) no disponibles en este equipo: {', '.join(omitidos)})")
    return estado, titulo, lineas


def texto_reporte(resultados) -> str:
    estado, titulo, lineas = resumen(resultados)
    salida = [
        "REPORTE DE DIAGNÓSTICO DEL EQUIPO",
        "=" * 34,
        f"Fecha:   {datetime.datetime.now():%d/%m/%Y %H:%M}",
        f"Equipo:  {platform.node()}",
        f"Sistema: {descripcion_sistema()}",
        "",
    ]
    for nombre, est, detalle in resultados:
        salida.append(f"[{ETIQUETAS[est]:^13}] {nombre}: {detalle}")
    salida += ["", "RESULTADO: " + titulo.replace("\n", " "), *lineas, ""]
    return "\n".join(salida)


def carpeta_del_programa() -> str:
    """Carpeta donde está el programa (por ejemplo, la memoria USB)."""
    if getattr(sys, "frozen", False):
        ruta = os.path.dirname(sys.executable)
        if ".app/Contents/MacOS" in ruta:  # dentro de la app de macOS
            ruta = os.path.dirname(ruta.split(".app/Contents/MacOS")[0])
        return ruta
    return os.path.dirname(os.path.abspath(__file__))


def guardar_reporte(resultados) -> str:
    nombre = f"reporte_{re.sub(r'[^A-Za-z0-9_-]', '_', platform.node()) or 'equipo'}_" \
             f"{datetime.datetime.now():%Y-%m-%d_%H%M}.txt"
    for carpeta in (carpeta_del_programa(), os.path.expanduser("~")):
        ruta = os.path.join(carpeta, nombre)
        try:
            with open(ruta, "w", encoding="utf-8") as f:
                f.write(texto_reporte(resultados))
            return ruta
        except OSError:
            continue
    raise OSError("No se pudo guardar el reporte")


# ---------------------------------------------------------------------------
# Modo consola
# ---------------------------------------------------------------------------

def modo_consola() -> int:
    if ES_WINDOWS:
        os.system("")  # activa los colores en la consola de Windows
    c = {OK: "\033[32m", AVISO: "\033[33m", ERROR: "\033[31m", OMITIDO: "\033[90m", "run": "\033[93m", "fin": "\033[0m"}
    print(f"\nDIAGNÓSTICO DEL EQUIPO — {descripcion_sistema()}\n")
    resultados = []
    for nombre, funcion in lista_revisiones(pruebas_fisicas=False, escaneo="--sin-escaneo" not in sys.argv):
        print(f"{c['run']}  … {nombre}: revisando{c['fin']}", end="\r", flush=True)
        if funcion == "escaneo":
            def avance(seg, nombre=nombre):
                print(f"\r\033[K{c['run']}  … {nombre}: escaneando {seg // 60:02d}:{seg % 60:02d}{c['fin']}",
                      end="", flush=True)
            estado, detalle = correr_revision(lambda: escanear_virus(avance))
        else:
            estado, detalle = correr_revision(funcion)
        resultados.append((nombre, estado, detalle))
        print(f"\r\033[K{c[estado]}[{ETIQUETAS[estado]:^13}]{c['fin']} {nombre}: {detalle}")
    estado, titulo, lineas = resumen(resultados)
    print(f"\n{c[estado]}{titulo}{c['fin']}")
    for linea in lineas:
        print("  " + linea)
    if AMENAZAS["lista"]:
        accion = "eliminarlas" if AMENAZAS["motor"] == "defender" else "moverlas a la cuarentena"
        if input(f"\n¿Quieres {accion}? (s/n): ").strip().lower() == "s":
            print(eliminar_amenazas()[1])
    print()
    return 1 if estado == ERROR else 0


# ---------------------------------------------------------------------------
# Ventana gráfica (tkinter viene incluido con Python)
# ---------------------------------------------------------------------------

# Estilo "terminal" inspirado en el tema oscuro de Visual Studio Code
FUENTE = {"Windows": "Consolas", "Darwin": "Menlo"}.get(SISTEMA, "DejaVu Sans Mono")
FONDO = "#1e1e1e"       # fondo del editor
PANEL = "#252526"       # fondo de las filas en espera
TEXTO = "#d4d4d4"       # texto normal
TENUE = "#858585"       # comentarios
CIAN = "#9cdcfe"        # detalles
VERDE = "#4ec96b"
AMARILLO = "#ffd866"
ROJO = "#ff5f56"
NARANJA = "#ffa94d"
AZUL_ESTADO = "#007acc"  # barra de estado inferior
COLORES = {  # fondo de la fila, color del texto/indicador, texto del estado
    "pendiente": (PANEL, "#5a5a5a", "[ EN ESPERA ]"),
    "corriendo": ("#363015", AMARILLO, "[ REVISANDO ]"),
    OK: ("#1c2b20", VERDE, "[     OK    ]"),
    AVISO: ("#33271a", NARANJA, "[   AVISO   ]"),
    ERROR: ("#3a1e1e", ROJO, "[   ERROR   ]"),
    OMITIDO: (PANEL, TENUE, "[    N/D    ]"),
}
COLOR_BANNER = {OK: ("#12351f", VERDE), AVISO: ("#3a2a14", NARANJA), ERROR: ("#3f1515", ROJO)}


class Ventana:
    def __init__(self, root):
        import tkinter as tk
        from tkinter import ttk
        self.tk, self.ttk, self.root = tk, ttk, root
        self.cola: queue.Queue = queue.Queue()
        self.evento = threading.Event()
        self.respuesta = None
        self.resultados: list = []
        self.revisiones = lista_revisiones(pruebas_fisicas=True)
        self.trabajando = False

        root.title("Diagnóstico del equipo")
        root.geometry("900x720")
        root.minsize(720, 520)
        root.configure(bg=FONDO)
        self._construir()
        root.after(100, self._atender_cola)
        root.after(500, self.iniciar)

    # ---- construcción de la ventana ----
    def _construir(self):
        tk, ttk = self.tk, self.ttk
        # Pestaña superior, como un archivo abierto en Visual Studio Code
        pestanas = tk.Frame(self.root, bg="#2d2d2d")
        pestanas.pack(fill="x")
        tk.Label(pestanas, text="  ● diagnostico.py  ", font=(FUENTE, 10), bg=FONDO, fg=TEXTO,
                 pady=6).pack(side="left")
        tk.Label(pestanas, text="TERMINAL", font=(FUENTE, 9, "bold"), bg="#2d2d2d", fg=TENUE,
                 padx=12).pack(side="left")

        cab = tk.Frame(self.root, bg=FONDO)
        cab.pack(fill="x", padx=20, pady=(14, 4))
        linea = tk.Frame(cab, bg=FONDO)
        linea.pack(anchor="w")
        tk.Label(linea, text="usuario@" + (platform.node() or "equipo")[:20], font=(FUENTE, 15, "bold"),
                 bg=FONDO, fg=VERDE).pack(side="left")
        tk.Label(linea, text=":~$ ", font=(FUENTE, 15, "bold"), bg=FONDO, fg="#569cd6").pack(side="left")
        tk.Label(linea, text="./diagnostico --escanear", font=(FUENTE, 15), bg=FONDO, fg=TEXTO).pack(side="left")
        self.cursor = tk.Label(linea, text="█", font=(FUENTE, 15), bg=FONDO, fg=VERDE)
        self.cursor.pack(side="left")
        tk.Label(cab, text=f"# {descripcion_sistema()}", font=(FUENTE, 10),
                 bg=FONDO, fg="#6a9955").pack(anchor="w", pady=(2, 0))

        estilo = ttk.Style()
        try:
            estilo.theme_use("clam")
        except tk.TclError:
            pass
        estilo.configure("Diag.Horizontal.TProgressbar", troughcolor="#2d2d2d", thickness=6,
                         background=VERDE, bordercolor="#2d2d2d", lightcolor=VERDE, darkcolor=VERDE)
        estilo.configure("TButton", background="#2d2d2d", foreground=TEXTO, bordercolor="#3c3c3c",
                         focuscolor="#3c3c3c", lightcolor="#2d2d2d", darkcolor="#2d2d2d", font=(FUENTE, 10),
                         padding=(12, 5))
        estilo.map("TButton", background=[("disabled", "#252526"), ("active", "#3c3c3c")],
                   foreground=[("disabled", "#5a5a5a")])
        estilo.configure("Vertical.TScrollbar", background="#424242", troughcolor=FONDO,
                         bordercolor=FONDO, arrowcolor=TENUE, lightcolor="#424242", darkcolor="#424242")
        self.progreso = ttk.Progressbar(self.root, style="Diag.Horizontal.TProgressbar",
                                        maximum=len(self.revisiones), mode="determinate")
        self.progreso.pack(fill="x", padx=20, pady=(4, 8))

        # Pie de la ventana (pruebas físicas, resultado y botones), siempre visible
        self.pie = tk.Frame(self.root, bg=FONDO)
        self.pie.pack(side="bottom", fill="x")

        # Zona con desplazamiento para las filas
        marco = tk.Frame(self.root, bg=FONDO)
        marco.pack(fill="both", expand=True, padx=12)
        self.lienzo = tk.Canvas(marco, bg=FONDO, highlightthickness=0)
        barra = ttk.Scrollbar(marco, orient="vertical", command=self.lienzo.yview)
        self.interior = tk.Frame(self.lienzo, bg=FONDO)
        self.interior.bind("<Configure>", lambda e: self.lienzo.configure(scrollregion=self.lienzo.bbox("all")))
        id_ventana = self.lienzo.create_window((0, 0), window=self.interior, anchor="nw")
        self.lienzo.bind("<Configure>", lambda e: self.lienzo.itemconfigure(id_ventana, width=e.width))
        self.lienzo.configure(yscrollcommand=barra.set)
        self.lienzo.pack(side="left", fill="both", expand=True)
        barra.pack(side="right", fill="y")
        self.root.bind_all("<MouseWheel>", self._rueda)
        self.root.bind_all("<Button-4>", lambda e: self.lienzo.yview_scroll(-2, "units"))
        self.root.bind_all("<Button-5>", lambda e: self.lienzo.yview_scroll(2, "units"))

        self.filas = []
        for nombre, _ in self.revisiones:
            fila = tk.Frame(self.interior, padx=12, pady=7)
            punto = tk.Label(fila, text="›", font=(FUENTE, 13, "bold"))
            titulo = tk.Label(fila, text=nombre, font=(FUENTE, 10, "bold"), width=33, anchor="w", fg=TEXTO)
            detalle = tk.Label(fila, text="", font=(FUENTE, 9), anchor="w", justify="left",
                               wraplength=320, fg=CIAN)
            estado = tk.Label(fila, text="", font=(FUENTE, 10, "bold"), width=15, anchor="e")
            punto.grid(row=0, column=0, padx=(0, 8))
            titulo.grid(row=0, column=1, sticky="w")
            detalle.grid(row=0, column=2, sticky="we", padx=8)
            estado.grid(row=0, column=3, sticky="e")
            fila.columnconfigure(2, weight=1)
            fila.bind("<Configure>", lambda e, d=detalle, t=titulo, s=estado:
                      d.configure(wraplength=max(180, e.width - t.winfo_width() - s.winfo_width() - 70)))
            fila.pack(fill="x", pady=2, padx=6)
            self.filas.append({"marco": fila, "punto": punto, "titulo": titulo, "detalle": detalle, "estado": estado})
            self._pintar(len(self.filas) - 1, "pendiente", "")

        # Zona de pruebas físicas (oculta hasta que se necesita)
        self.zona_prueba = tk.Frame(self.pie, bg="#363015", padx=16, pady=12,
                                    highlightthickness=1, highlightbackground=AMARILLO)
        self.texto_prueba = tk.Label(self.zona_prueba, text="", font=(FUENTE, 11, "bold"),
                                     bg="#363015", fg=AMARILLO)
        self.texto_prueba.pack(side="left")
        ttk.Button(self.zona_prueba, text="Omitir prueba", command=self._omitir).pack(side="right")
        self.zona_clic = tk.Label(self.zona_prueba, text="[ HAZ CLIC AQUÍ ]", font=(FUENTE, 11, "bold"),
                                  bg=VERDE, fg="#111111", padx=18, pady=8, cursor="hand2")
        self.zona_clic.bind("<Button>", self._clic)

        # Resultado final (oculto hasta terminar)
        self.zona_resultado = tk.Frame(self.pie, bg=FONDO)
        self.banner = tk.Label(self.zona_resultado, text="", font=(FUENTE, 14, "bold"),
                               padx=16, pady=12, justify="left", anchor="w", highlightthickness=1)
        self.banner.pack(fill="x")
        self.lista = tk.Label(self.zona_resultado, text="", font=(FUENTE, 9), bg=FONDO, fg=TEXTO,
                              justify="left", anchor="w", wraplength=840)
        estilo_peligro = ttk.Style()
        estilo_peligro.configure("Peligro.TButton", background="#5a1d1d", foreground=ROJO, bordercolor=ROJO,
                                 lightcolor="#5a1d1d", darkcolor="#5a1d1d", font=(FUENTE, 10, "bold"))
        estilo_peligro.map("Peligro.TButton", background=[("active", "#7a2525")])
        self.btn_eliminar = ttk.Button(self.zona_resultado, text="", style="Peligro.TButton",
                                       command=self._eliminar)
        self.zona_resultado.bind("<Configure>", lambda e: self.lista.configure(wraplength=max(300, e.width - 10)))
        self.lista.pack(fill="x", pady=(6, 0))

        self.botones = tk.Frame(self.pie, bg=FONDO)
        self.botones.pack(fill="x", padx=20, pady=12)
        ttk.Button(self.botones, text="Cerrar", command=self.root.destroy).pack(side="right")
        self.btn_guardar = ttk.Button(self.botones, text="Guardar reporte", command=self._guardar, state="disabled")
        self.btn_guardar.pack(side="right", padx=8)
        self.btn_repetir = ttk.Button(self.botones, text="Volver a revisar", command=self.iniciar, state="disabled")
        self.btn_repetir.pack(side="right")
        self.var_escaneo = tk.BooleanVar(value=True)
        tk.Checkbutton(self.botones, text="Escanear virus", variable=self.var_escaneo, font=(FUENTE, 10),
                       bg=FONDO, fg=TEXTO, selectcolor="#2d2d2d", activebackground=FONDO,
                       activeforeground=VERDE, highlightthickness=0).pack(side="left")
        if ES_WINDOWS and not es_administrador():
            ttk.Button(self.botones, text="Abrir como administrador",
                       command=self._como_administrador).pack(side="left", padx=8)
        self.mensaje = tk.Label(self.pie, text="", font=(FUENTE, 9), bg=FONDO, fg="#6a9955",
                                justify="left", anchor="w")
        self.mensaje.pack(fill="x", padx=20, before=self.botones)

        # Barra de estado azul, como la de Visual Studio Code
        barra_estado = tk.Frame(self.pie, bg=AZUL_ESTADO)
        barra_estado.pack(fill="x", side="bottom")
        self.texto_estado = tk.Label(barra_estado, text="", font=(FUENTE, 9), bg=AZUL_ESTADO,
                                     fg="white", padx=10, pady=2)
        self.texto_estado.pack(side="left")
        tk.Label(barra_estado, text=f"Python {platform.python_version()}  UTF-8  {SISTEMA}",
                 font=(FUENTE, 9), bg=AZUL_ESTADO, fg="white", padx=10).pack(side="right")
        self._parpadear()

    def _parpadear(self):
        """Cursor parpadeante mientras el escaneo está en marcha."""
        visible = self.cursor.cget("fg") != FONDO
        self.cursor.configure(fg=FONDO if (visible and self.trabajando) else VERDE)
        self.root.after(500, self._parpadear)

    def _rueda(self, e):
        paso = -1 if e.delta > 0 else 1
        if not ES_MAC:
            paso *= 2
        self.lienzo.yview_scroll(paso, "units")

    def _pintar(self, i, estado, detalle=None):
        fondo, color, texto = COLORES[estado]
        f = self.filas[i]
        for w in f.values():
            w.configure(bg=fondo)
        f["punto"].configure(fg=color)
        f["estado"].configure(fg=color, text=texto)
        if detalle is not None:
            f["detalle"].configure(text=detalle)

    def _seguir(self, i):
        """Desplaza la lista para que se vea la fila que se está revisando."""
        self.root.update_idletasks()
        alto = max(self.interior.winfo_height(), 1)
        y = self.filas[i]["marco"].winfo_y()
        self.lienzo.yview_moveto(max(0.0, (y - 120) / alto))

    # ---- ejecución ----
    def iniciar(self):
        if self.trabajando:
            return
        self.trabajando = True
        self.incluir_escaneo = self.var_escaneo.get()
        AMENAZAS.update(motor=None, lista=[])
        self.btn_eliminar.pack_forget()
        self.resultados = []
        self.progreso["value"] = 0
        self.zona_resultado.pack_forget()
        self.mensaje.configure(text="")
        self.btn_repetir.configure(state="disabled")
        self.btn_guardar.configure(state="disabled")
        for i in range(len(self.filas)):
            self._pintar(i, "pendiente", "")
        threading.Thread(target=self._trabajar, daemon=True).start()

    def _trabajar(self):
        """Corre en segundo plano para que la ventana no se congele."""
        for i, (nombre, funcion) in enumerate(self.revisiones):
            self.cola.put(("inicio", i))
            inicio = time.time()
            if funcion == "escaneo":
                if not self.incluir_escaneo:
                    estado, detalle = OMITIDO, "Escaneo omitido (activa la casilla «Escanear virus»)"
                else:
                    self.cola.put(("detalle", i, "Escaneo rápido en curso… puede tardar varios minutos"))
                    avance = lambda seg, i=i: self.cola.put(
                        ("detalle", i, f"Escaneo rápido en curso… {seg // 60:02d}:{seg % 60:02d} (puede tardar varios minutos)"))
                    estado, detalle = correr_revision(lambda: escanear_virus(avance))
            elif isinstance(funcion, str):
                estado, detalle = self._prueba_fisica(funcion)
            else:
                estado, detalle = correr_revision(funcion)
                pausa = 0.5 - (time.time() - inicio)  # para que se alcance a ver el amarillo
                if pausa > 0:
                    time.sleep(pausa)
            self.resultados.append((nombre, estado, detalle))
            self.cola.put(("fin", i, estado, detalle))
        self.cola.put(("terminado",))

    def _atender_cola(self):
        try:
            while True:
                msg = self.cola.get_nowait()
                if msg[0] == "inicio":
                    self._pintar(msg[1], "corriendo", "")
                    self._seguir(msg[1])
                elif msg[0] == "fin":
                    _, i, estado, detalle = msg
                    self._pintar(i, estado, detalle)
                    self.progreso["value"] = i + 1
                    errores = sum(1 for r in self.resultados if r[1] == ERROR)
                    self.texto_estado.configure(
                        text=f"⟳ escaneando {i + 1}/{len(self.revisiones)}   ✖ {errores} error(es)")
                elif msg[0] == "detalle":
                    self.filas[msg[1]]["detalle"].configure(text=msg[2])
                elif msg[0] == "pedir":
                    self._mostrar_prueba(msg[1])
                elif msg[0] == "ocultar":
                    self._ocultar_prueba()
                elif msg[0] == "terminado":
                    self._mostrar_resultado()
                elif msg[0] == "eliminado":
                    self._tras_eliminar(msg[1], msg[2])
        except queue.Empty:
            pass
        self.root.after(100, self._atender_cola)

    # ---- pruebas físicas ----
    def _prueba_fisica(self, tipo):
        self.evento.clear()
        self.respuesta = None
        self.cola.put(("pedir", tipo))
        llego = self.evento.wait(LIMITE_PRUEBA_FISICA)
        self.cola.put(("ocultar",))
        if not llego:
            que = "El teclado no respondió" if tipo == "teclado" else "No se detectó ningún clic"
            return ERROR, f"{que} en {LIMITE_PRUEBA_FISICA} segundos — revisa que esté conectado"
        if self.respuesta == OMITIR:
            return OMITIDO, "Prueba omitida por el usuario"
        if tipo == "teclado":
            return OK, f"El teclado responde (tecla «{self.respuesta}»)"
        return OK, "El ratón o touchpad responde correctamente"

    def _mostrar_prueba(self, tipo):
        if tipo == "teclado":
            self.texto_prueba.configure(text=f"Prueba de teclado: presiona cualquier tecla ({LIMITE_PRUEBA_FISICA} s)")
            self.zona_clic.pack_forget()
            self.root.bind("<Key>", self._tecla)
            self.root.focus_force()
        else:
            self.texto_prueba.configure(text=f"Prueba de ratón: haz clic en el botón ({LIMITE_PRUEBA_FISICA} s)")
            self.zona_clic.pack(side="right", padx=12)
        self.zona_prueba.pack(fill="x", padx=18, pady=(8, 0), before=self.mensaje)

    def _ocultar_prueba(self):
        self.root.unbind("<Key>")
        self.zona_clic.pack_forget()
        self.zona_prueba.pack_forget()

    def _tecla(self, e):
        self.root.unbind("<Key>")
        self.respuesta = e.keysym if e.keysym and e.keysym != "??" else "tecla"
        self.evento.set()

    def _clic(self, _e):
        self.respuesta = "clic"
        self.evento.set()

    def _omitir(self):
        self.respuesta = OMITIR
        self.evento.set()

    # ---- resultado ----
    def _mostrar_resultado(self):
        self.trabajando = False
        estado, titulo, lineas = resumen(self.resultados)
        simbolo = {OK: "✔", AVISO: "!", ERROR: "✖"}[estado]
        fondo, color = COLOR_BANNER[estado]
        self.banner.configure(text=f"{simbolo}  {titulo}", bg=fondo, fg=color,
                              highlightbackground=color, highlightcolor=color)
        errores = sum(1 for r in self.resultados if r[1] == ERROR)
        self.texto_estado.configure(text=f"✔ escaneo terminado   ✖ {errores} error(es)")
        self.lista.configure(text="\n".join(lineas))
        self.zona_resultado.pack(fill="x", padx=20, pady=(10, 0), before=self.mensaje)
        self.btn_repetir.configure(state="normal")
        self.btn_guardar.configure(state="normal")
        if AMENAZAS["lista"]:
            texto = "Eliminar amenazas" if AMENAZAS["motor"] == "defender" else "Mover a cuarentena"
            self.btn_eliminar.configure(text=f"✖  {texto} ({len(AMENAZAS['lista'])})", state="normal")
            self.btn_eliminar.pack(anchor="w", pady=(8, 0))
        else:
            self.btn_eliminar.pack_forget()

    def _como_administrador(self):
        if reabrir_como_administrador():
            self.root.destroy()
        else:
            self.mensaje.configure(text="No se otorgaron permisos de administrador")

    def _eliminar(self):
        from tkinter import messagebox
        lista = "\n".join(f"• {a}" for a in AMENAZAS["lista"][:10])
        if AMENAZAS["motor"] == "defender":
            pregunta = f"Microsoft Defender eliminará estas amenazas:\n\n{lista}\n\n¿Continuar?"
        else:
            pregunta = (f"Estos archivos se moverán a la carpeta Cuarentena_diagnostico "
                        f"(no se borran, pero ya no podrán abrirse):\n\n{lista}\n\n¿Continuar?")
        if not messagebox.askyesno("Eliminar amenazas", pregunta, parent=self.root):
            return
        self.btn_eliminar.configure(state="disabled", text="Eliminando…")

        def trabajar():
            exito, texto = eliminar_amenazas()
            self.cola.put(("eliminado", exito, texto))
        threading.Thread(target=trabajar, daemon=True).start()

    def _tras_eliminar(self, exito, texto):
        for i, (nombre, estado, detalle) in enumerate(self.resultados):
            if nombre in ("Escaneo de virus", "Amenazas registradas") and estado == ERROR:
                nuevo = (nombre, OK if exito else ERROR, texto)
                self.resultados[i] = nuevo
                indice = [n for n, _ in self.revisiones].index(nombre)
                self._pintar(indice, nuevo[1], texto)
        self._mostrar_resultado()
        self.mensaje.configure(text=texto)

    def _guardar(self):
        try:
            ruta = guardar_reporte(self.resultados)
            self.mensaje.configure(text=f"Reporte guardado en: {ruta}")
        except OSError as e:
            self.mensaje.configure(text=str(e))


def main() -> int:
    if "--consola" in sys.argv or "-c" in sys.argv:
        return modo_consola()
    if "--version" in sys.argv:
        print(f"Diagnóstico del equipo {VERSION}")
        return 0
    try:
        import tkinter as tk
        root = tk.Tk()
    except Exception:
        print("No se pudo abrir la ventana gráfica; se usará el modo consola.")
        return modo_consola()
    Ventana(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
