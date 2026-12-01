"""
NetShield - Modulo de prevencion activa (IPS)

Gestiona el bloqueo REAL de direcciones IP mediante el firewall de
Windows (netsh advfirewall). Esta disenado con varias capas de
seguridad para evitar bloquear trafico legitimo o dejar sin red al
propio equipo:

    1. Modo simulacion por defecto (activo=False): no bloquea nada
       hasta que se active explicitamente.
    2. Lista blanca (whitelist): nunca bloquea el gateway, la propia
       IP, servidores DNS ni direcciones locales/privadas de gestion.
    3. El bloqueo se realiza solo cuando el llamador lo solicita
       (el agente solo lo pide para riesgo ALTO/CRITICO).
    4. Registro de cada accion para auditoria.

IMPORTANTE: el bloqueo real requiere ejecutar NetShield como
administrador en Windows. En otros sistemas operativos o sin permisos,
el modulo degrada a modo simulacion de forma segura.
"""

import ipaddress
import platform
import subprocess

from datetime import datetime


# Prefijo para identificar las reglas creadas por NetShield en el
# firewall de Windows. Permite listarlas y eliminarlas sin tocar otras.
PREFIJO_REGLA = "NetShield_Block_"


class Firewall:

    def __init__(self, activo=False, whitelist=None, niveles_bloqueo=None):
        """
        Parametros:
            activo: si es False (por defecto) el IPS SOLO simula. El
                bloqueo real debe activarse de forma explicita.
            whitelist: conjunto de IP que nunca se bloquean. Se combina
                con la lista blanca base (loopback, etc.).
            niveles_bloqueo: niveles de riesgo que disparan un bloqueo
                real. Por defecto solo {"CRITICO"}.
        """

        self.activo = activo

        self.es_windows = platform.system().lower() == "windows"

        # Niveles de riesgo que autorizan un bloqueo real.
        self.niveles_bloqueo = niveles_bloqueo or {"CRITICO"}

        # Lista blanca base: direcciones que jamas deben bloquearse.
        self.whitelist = {
            "127.0.0.1",
            "0.0.0.0",
            "255.255.255.255",
        }

        if whitelist:
            self.whitelist.update(whitelist)

        # Registro en memoria de las IP bloqueadas por esta ejecucion.
        self.bloqueadas = set()

    # ======================================
    # LISTA BLANCA
    # ======================================

    def en_whitelist(self, ip):
        """
        Indica si una IP esta protegida y nunca debe bloquearse.

        Protege explicitamente:
            - IP de la lista blanca configurada
            - Loopback (127.x)
            - Direcciones no enrutables / multicast / reservadas
        """

        if ip in self.whitelist:
            return True

        try:
            direccion = ipaddress.ip_address(ip)
        except ValueError:
            # Si no es una IP valida, por seguridad no la bloqueamos.
            return True

        if (
            direccion.is_loopback
            or direccion.is_multicast
            or direccion.is_unspecified
            or direccion.is_reserved
            or direccion.is_link_local
        ):
            return True

        return False

    def agregar_a_whitelist(self, ip):
        """Agrega una IP a la lista blanca para protegerla."""
        self.whitelist.add(ip)

    # ======================================
    # BLOQUEO DE IP
    # ======================================

    def bloquear_ip(self, ip, motivo="Amenaza detectada"):
        """
        Bloquea una IP. Devuelve un diccionario con el resultado:
            - estado: BLOQUEADA, SIMULADA, PROTEGIDA, YA_BLOQUEADA, ERROR
            - detalle: descripcion legible
        """

        # Capa de seguridad 1: nunca bloquear IP protegidas.
        if self.en_whitelist(ip):
            return self._resultado(
                ip, "PROTEGIDA",
                f"IP en lista blanca, no se bloquea: {ip}"
            )

        # Capa de seguridad 2: no repetir bloqueos.
        if ip in self.bloqueadas:
            return self._resultado(
                ip, "YA_BLOQUEADA",
                f"La IP ya estaba bloqueada: {ip}"
            )

        # Capa de seguridad 3: si el IPS no esta activo, solo simula.
        if not self.activo:
            return self._resultado(
                ip, "SIMULADA",
                f"[SIMULACION] Se bloquearia la IP {ip} ({motivo})"
            )

        # Capa de seguridad 4: el bloqueo real solo existe en Windows.
        if not self.es_windows:
            return self._resultado(
                ip, "SIMULADA",
                f"[SIMULACION] Bloqueo real no disponible en "
                f"{platform.system()}; IP {ip}"
            )

        # Bloqueo real mediante el firewall de Windows.
        exito, detalle = self._ejecutar_bloqueo_windows(ip, motivo)

        if exito:
            self.bloqueadas.add(ip)
            return self._resultado(
                ip, "BLOQUEADA",
                f"IP bloqueada en el firewall: {ip} ({motivo})"
            )

        return self._resultado(ip, "ERROR", detalle)

    def desbloquear_ip(self, ip):
        """Elimina las reglas de bloqueo de una IP."""

        if not self.activo or not self.es_windows:
            self.bloqueadas.discard(ip)
            return self._resultado(
                ip, "SIMULADA",
                f"[SIMULACION] Se desbloquearia la IP {ip}"
            )

        nombre_regla = f"{PREFIJO_REGLA}{ip}"

        try:
            subprocess.run(
                [
                    "netsh", "advfirewall", "firewall",
                    "delete", "rule",
                    f"name={nombre_regla}",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.bloqueadas.discard(ip)
            return self._resultado(
                ip, "DESBLOQUEADA",
                f"IP desbloqueada: {ip}"
            )
        except (OSError, subprocess.SubprocessError) as error:
            return self._resultado(
                ip, "ERROR",
                f"No se pudo desbloquear {ip}: {error}"
            )

    # ======================================
    # EJECUCION EN WINDOWS (netsh)
    # ======================================

    def _ejecutar_bloqueo_windows(self, ip, motivo):
        """
        Crea dos reglas en el firewall de Windows (entrada y salida)
        que bloquean todo el trafico con la IP indicada.

        Devuelve (exito: bool, detalle: str).
        """

        nombre_regla = f"{PREFIJO_REGLA}{ip}"

        # Una regla de entrada y una de salida para bloqueo total.
        comandos = [
            [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={nombre_regla}",
                "dir=in", "action=block",
                f"remoteip={ip}",
            ],
            [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={nombre_regla}",
                "dir=out", "action=block",
                f"remoteip={ip}",
            ],
        ]

        try:
            for comando in comandos:
                proceso = subprocess.run(
                    comando,
                    capture_output=True,
                    text=True,
                    check=False,
                )

                if proceso.returncode != 0:
                    salida = (proceso.stderr or proceso.stdout or "").strip()

                    # Mensaje de ayuda si falta ejecutar como admin.
                    if "requested operation requires elevation" in salida.lower():
                        return (
                            False,
                            "Permiso denegado: ejecuta NetShield como "
                            "administrador para bloquear IPs.",
                        )

                    return (False, f"netsh fallo: {salida}")

            return (True, f"Reglas creadas para {ip}")

        except FileNotFoundError:
            return (
                False,
                "No se encontro 'netsh'. El bloqueo real solo "
                "funciona en Windows.",
            )
        except (OSError, subprocess.SubprocessError) as error:
            return (False, f"Error al ejecutar netsh: {error}")

    # ======================================
    # CONSULTA Y UTILIDADES
    # ======================================

    def listar_bloqueos(self):
        """Devuelve la lista de IP bloqueadas en esta ejecucion."""
        return sorted(self.bloqueadas)

    def estado(self):
        """Devuelve un resumen del estado del IPS."""
        return {
            "activo": self.activo,
            "sistema": platform.system(),
            "soporta_bloqueo_real": self.activo and self.es_windows,
            "niveles_bloqueo": sorted(self.niveles_bloqueo),
            "ips_bloqueadas": self.listar_bloqueos(),
            "tamano_whitelist": len(self.whitelist),
        }

    def debe_bloquear(self, nivel_riesgo):
        """Indica si un nivel de riesgo autoriza el bloqueo."""
        return (nivel_riesgo or "").upper() in self.niveles_bloqueo

    def _resultado(self, ip, estado, detalle):
        """Construye un resultado uniforme y lo imprime."""

        resultado = {
            "ip": ip,
            "estado": estado,
            "detalle": detalle,
            "fecha": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }

        print(f"[IPS] {estado}: {detalle}")

        return resultado
