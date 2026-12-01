
from scapy.all import sniff, IP, TCP, UDP, ICMP, get_if_list, get_if_addr

from datetime import datetime

from monitoring.network_scanner import obtener_red_local

from detection.port_scan_detector import DetectorEscaneoPuertos
from detection.traffic_anomaly_detector import DetectorTraficoAnormal
from detection.brute_force_detector import DetectorFuerzaBruta
from detection.traffic_persistence_detector import DetectorPersistenciaTrafico
from detection.threat_correlation import MotorCorrelacionAmenazas
from storage.database import inicializar_bd, guardar_alerta

from detection.ml_anomaly_detector import (
    extraer_caracteristicas,
    VENTANA_SEGUNDOS
)

from detection.ml_predictor import DetectorAnomaliasML

from agent.agent import AgenteNetShield

from prevention.firewall import Firewall


# ==========================================
# INICIALIZAR DETECTORES
# ==========================================

detector_puertos = DetectorEscaneoPuertos(
    limite_puertos=8,
    ventana_segundos=10
)

detector_trafico = DetectorTraficoAnormal(
    limite_pps=100,
    ventana_segundos=5
)

detector_fuerza_bruta = DetectorFuerzaBruta(
    limite_intentos=10,
    ventana_segundos=30
)

detector_persistencia = DetectorPersistenciaTrafico(
    intervalo_maximo=15,
    umbral_persistente=3,
    umbral_critico=5
)

detector_correlacion = MotorCorrelacionAmenazas(
    ventana_segundos=30
)

detector_ml = DetectorAnomaliasML()

# ==========================================
# PREVENCION ACTIVA (IPS)
# ==========================================
# El IPS arranca DESACTIVADO por seguridad (activo=False): solo simula
# los bloqueos. Para activar el bloqueo real se usa la opcion del menu
# de main.py (requiere ejecutar como administrador en Windows).
# Por defecto solo bloquea amenazas de nivel CRITICO.

firewall = Firewall(activo=False, niveles_bloqueo={"CRITICO"})

agente = AgenteNetShield(firewall=firewall)

paquetes_ventana = []


# ==========================================
# CORRELACION Y PROCESAMIENTO DEL AGENTE
# ==========================================

def correlacionar_y_enviar(eventos):

    """
    Recibe uno o varios eventos relacionados,
    los procesa mediante el motor de correlación
    y envía al agente únicamente el último
    resultado consolidado.
    """

    resultado_correlacion = None

    for evento in eventos:

        resultado = detector_correlacion.analizar(evento)

        if resultado:
            resultado_correlacion = resultado

    if resultado_correlacion:

        print("\n========== CORRELACION DE AMENAZAS ==========")
        print("IP origen:", resultado_correlacion["ip_origen"])
        print("IP destino:", resultado_correlacion["ip_destino"])
        print("Riesgo:", resultado_correlacion["nivel_riesgo"])
        print(
            "Puntuacion:",
            resultado_correlacion["puntuacion_riesgo"]
        )
        print(
            "Senales:",
            resultado_correlacion["senales_detectadas"]
        )
        print(
            "Eventos correlacionados:",
            resultado_correlacion["eventos_correlacionados"]
        )
        print("==============================================\n")

        # El agente recibe el resultado consolidado.
        resultado_agente = agente.procesar_alerta(
            resultado_correlacion
        )

        # Guardar la respuesta completa del agente en SQLite.
        if resultado_agente:

            guardado = guardar_alerta(resultado_agente)

            if guardado:
                print("[DATABASE] Alerta guardada correctamente.")

    return resultado_correlacion


# ==========================================
# ANALISIS INDIVIDUAL DE PAQUETES
# ==========================================

def analizar_paquete(paquete):

    if IP not in paquete:
        return

    paquetes_ventana.append(paquete)

    # --------------------------------------
    # DETECTOR DE ESCANEO DE PUERTOS
    # --------------------------------------

    alerta = detector_puertos.analizar(paquete)

    if alerta:

        print("\n" + "!" * 55)
        print(" ALERTA DE SEGURIDAD: ESCANEO DE PUERTOS")
        print("!" * 55)

        print("IP origen:", alerta["ip_origen"])
        print("IP destino:", alerta["ip_destino"])
        print("Puertos:", alerta["puertos_detectados"])
        print("Cantidad:", alerta["cantidad_puertos"])

        print("!" * 55 + "\n")

        correlacionar_y_enviar([alerta])

    # --------------------------------------
    # DETECTOR DE TRAFICO ANORMAL
    # --------------------------------------

    alerta_trafico = detector_trafico.analizar(paquete)

    if alerta_trafico:

        print("\n" + "!" * 55)
        print(" ALERTA DE SEGURIDAD: TRAFICO ANORMAL")
        print("!" * 55)
        print("IP origen:", alerta_trafico["ip_origen"])
        print("IP destino:", alerta_trafico["ip_destino"])

        print("Protocolo:", alerta_trafico["protocolo"])
        print("Puerto origen:", alerta_trafico["puerto_origen"])
        print("Puerto destino:", alerta_trafico["puerto_destino"])

        print("Paquetes:", alerta_trafico["paquetes_detectados"])
        print("Paquetes por segundo:", alerta_trafico["paquetes_por_segundo"])

        print("Bytes:", alerta_trafico["bytes_detectados"])
        print("Bytes promedio por paquete:", alerta_trafico["bytes_promedio_paquete"])

        print("Ventana medida:", alerta_trafico["ventana_medida"], "segundos")
        print("!" * 55 + "\n")

        print("Ventana medida:",alerta_trafico["ventana_medida"],"segundos")
        print("Bytes promedio por paquete:",
              round(alerta_trafico["bytes_detectados"]/ alerta_trafico["paquetes_detectados"],2))
        
        if alerta_trafico:
            
            print(
                "Protocolo:",
                paquete.sprintf("%IP.proto%")
            )

            if TCP in paquete:
                print("Puerto origen:", paquete[TCP].sport)
                print("Puerto destino:", paquete[TCP].dport)

            elif UDP in paquete:
                print("Puerto origen:", paquete[UDP].sport)
                print("Puerto destino:", paquete[UDP].dport)

        # La alerta original entra primero al motor.
        eventos_relacionados = [alerta_trafico]

        # ----------------------------------
        # DETECTOR DE PERSISTENCIA
        # ----------------------------------

        clasificacion = detector_persistencia.analizar(
            alerta_trafico
        )

        if clasificacion:

            print("\n========== ANALISIS DE PERSISTENCIA ==========")
            print("IP destino:", clasificacion["ip_destino"])
            print("IP origen:", clasificacion["ip_origen"])
            print("Estado:", clasificacion["estado"])
            print(
                "Alertas repetidas:",
                clasificacion["alertas_repetidas"]
            )
            print(
                "Duracion:",
                clasificacion["duracion_segundos"],
                "segundos"
            )
            print("==============================================\n")

            # La clasificación también se correlaciona.
            eventos_relacionados.append(clasificacion)

        # Una sola decisión del agente para este conjunto.
        correlacionar_y_enviar(eventos_relacionados)

    # --------------------------------------
    # DETECTOR DE POSIBLE FUERZA BRUTA
    # --------------------------------------

    alerta_fuerza_bruta = detector_fuerza_bruta.analizar(paquete)

    if alerta_fuerza_bruta:

        print("\n" + "!" * 55)
        print(" ALERTA DE SEGURIDAD: POSIBLE FUERZA BRUTA")
        print("!" * 55)

        print("IP origen:", alerta_fuerza_bruta["ip_origen"])
        print("IP destino:", alerta_fuerza_bruta["ip_destino"])
        print("Puerto destino:", alerta_fuerza_bruta["puerto_destino"])

        print(
            "Intentos detectados:",
            alerta_fuerza_bruta["intentos_detectados"]
        )

        print("!" * 55 + "\n")

        correlacionar_y_enviar([alerta_fuerza_bruta])

    # --------------------------------------
    # MOSTRAR INFORMACION DEL PAQUETE
    # --------------------------------------

    ip_origen = paquete[IP].src
    ip_destino = paquete[IP].dst

    tamano = len(paquete)

    protocolo = "OTRO"
    puerto_origen = "-"
    puerto_destino = "-"

    if TCP in paquete:
        protocolo = "TCP"
        puerto_origen = paquete[TCP].sport
        puerto_destino = paquete[TCP].dport

    elif UDP in paquete:
        protocolo = "UDP"
        puerto_origen = paquete[UDP].sport
        puerto_destino = paquete[UDP].dport

    elif ICMP in paquete:
        protocolo = "ICMP"

    hora = datetime.now().strftime("%H:%M:%S")

    print(
        f"[{hora}] {protocolo:<5} | "
        f"{ip_origen}:{puerto_origen} -> "
        f"{ip_destino}:{puerto_destino} | "
        f"{tamano} bytes"
    )


# ==========================================
# ANALISIS DE MACHINE LEARNING
# ==========================================

def analizar_ventana_ml(paquetes):

    if not paquetes:
        return

    caracteristicas = extraer_caracteristicas(paquetes)

    resultado_ml = detector_ml.analizar(caracteristicas)

    estado = resultado_ml["estado"]
    puntuacion = resultado_ml["puntuacion"]

    print("\n========== ANALISIS MACHINE LEARNING ==========")
    print("Paquetes analizados:", len(paquetes))
    print("Estado ML:", estado)
    print("Puntuacion:", puntuacion)


    if estado == "ANOMALO":

        print("\n¡ALERTA DE MACHINE LEARNING!")
        print("Se detecto un comportamiento inusual en la red.")

        # Crear una copia de la alerta del predictor
        alerta_ml = dict(resultado_ml)

        # Identificar explícitamente el tipo de amenaza
        alerta_ml["tipo"] = "ANOMALIA_ML"

        # No inventar direcciones IP
        alerta_ml.pop("ip_origen", None)
        alerta_ml.pop("ip_destino", None)

        print("Tipo de amenaza:", alerta_ml["tipo"])
        print("Puntuacion ML:", alerta_ml["puntuacion"])

        # Enviar al motor de correlación
        correlacionar_y_enviar([alerta_ml])


    print("===============================================\n")


# ==========================================
# INICIAR MONITOREO
# ==========================================

def iniciar_monitoreo():

    try:

        # Inicializar almacenamiento de NetShield.
        inicializar_bd()

        print("[DATABASE] Base de datos SQLite preparada.")

        nombre, ip, red = obtener_red_local()

        # Proteger la propia IP para no auto-bloquearse nunca.
        firewall.agregar_a_whitelist(ip)

        interfaz = None

        for dispositivo in get_if_list():

            try:
                if get_if_addr(dispositivo) == ip:
                    interfaz = dispositivo
                    break

            except Exception:
                continue

        if interfaz is None:
            raise RuntimeError(
                "No se encontró la interfaz Scapy correspondiente."
            )

        print("\n========== NETSHIELD MONITOR ==========")
        print(f"Interfaz Windows: {nombre}")
        print(f"Interfaz Scapy: {interfaz}")
        print(f"IP local: {ip}")
        print(f"Red: {red}")

        print("\nDetectores activos:")
        print("- Escaneo de puertos")
        print("- Trafico anormal")
        print("- Posible fuerza bruta")
        print("- Persistencia de trafico anormal")
        print("- Motor de correlacion de amenazas")
        print("- Machine Learning: Isolation Forest")
        print("- Agente inteligente NetShield")

        estado_ips = firewall.estado()
        modo_ips = (
            "ACTIVO (bloqueo real)"
            if estado_ips["soporta_bloqueo_real"]
            else "SIMULACION (sin bloqueo real)"
        )
        print(f"- Prevencion activa (IPS): {modo_ips}")
        print(f"  Niveles que bloquean: {estado_ips['niveles_bloqueo']}")

        print("\nCapturando paquetes...")
        print(f"Analisis ML cada {VENTANA_SEGUNDOS} segundos.")
        print("Presiona CTRL + C para detener.\n")

        while True:

            paquetes_ventana.clear()

            sniff(
                iface=interfaz,
                filter="ip",
                prn=analizar_paquete,
                timeout=VENTANA_SEGUNDOS,
                store=False
            )

            analizar_ventana_ml(paquetes_ventana)

    except KeyboardInterrupt:

        print("\nMonitoreo detenido.")

        agente.mostrar_estadisticas()

    except Exception as error:

        print(f"\nError en el monitoreo: {error}")


if __name__ == "__main__":
    iniciar_monitoreo()
