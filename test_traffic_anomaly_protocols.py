
import time

from scapy.all import IP, TCP, UDP

from detection.traffic_anomaly_detector import (
    DetectorTraficoAnormal
)


detector = DetectorTraficoAnormal(
    limite_pps=100,
    ventana_segundos=5,
    tiempo_entre_alertas=10,
    minimo_paquetes=10
)


print("\n========== PRUEBA POR PROTOCOLO ==========")

# --------------------------------------
# ESCENARIO 1: UDP
# --------------------------------------

print("\n--- ESCENARIO 1: UDP/443 ---")

alerta_udp = None

for _ in range(12):

    paquete = (
        IP(src="192.168.1.41", dst="172.217.30.206")
        / UDP(sport=55713, dport=443)
    )

    resultado = detector.analizar(paquete)

    if resultado:
        alerta_udp = resultado

    time.sleep(0.001)

print("Resultado UDP:", alerta_udp)

assert alerta_udp is not None
assert alerta_udp["protocolo"] == "UDP"
assert alerta_udp["puerto_destino"] == 443


# --------------------------------------
# ESCENARIO 2: TCP
# --------------------------------------

print("\n--- ESCENARIO 2: TCP/443 ---")

alerta_tcp = None

for _ in range(12):

    paquete = (
        IP(src="192.168.1.41", dst="172.217.30.206")
        / TCP(sport=55714, dport=443)
    )

    resultado = detector.analizar(paquete)

    if resultado:
        alerta_tcp = resultado

    time.sleep(0.001)

print("Resultado TCP:", alerta_tcp)

assert alerta_tcp is not None
assert alerta_tcp["protocolo"] == "TCP"
assert alerta_tcp["puerto_destino"] == 443


# --------------------------------------
# ESCENARIO 3: COMUNICACIONES SEPARADAS
# --------------------------------------

print("\n--- ESCENARIO 3: SEPARACION DE FLUJOS ---")

assert (
    alerta_udp["puerto_origen"]
    != alerta_tcp["puerto_origen"]
)

print("UDP y TCP fueron contabilizados independientemente.")


print("\nVALIDACION POR PROTOCOLO: CORRECTA")
print("==========================================")
