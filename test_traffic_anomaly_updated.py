
import time

from scapy.all import IP, UDP

from detection.traffic_anomaly_detector import (
    DetectorTraficoAnormal
)


detector = DetectorTraficoAnormal(
    limite_pps=100,
    ventana_segundos=5,
    tiempo_entre_alertas=10,
    minimo_paquetes=10
)


print("\n========== PRUEBA DETECTOR DE TRAFICO ==========")

# ESCENARIO 1: pocos paquetes a alta velocidad
print("\n--- ESCENARIO 1: 4 paquetes ---")

alerta = None

for _ in range(4):
    paquete = IP(
        src="192.168.1.50",
        dst="192.168.1.10"
    ) / UDP()

    resultado = detector.analizar(paquete)

    if resultado:
        alerta = resultado

    time.sleep(0.001)

print("Resultado:", alerta)

assert alerta is None


# ESCENARIO 2: 15 paquetes a alta velocidad
print("\n--- ESCENARIO 2: 15 paquetes ---")

alerta = None

for _ in range(15):
    paquete = IP(
        src="192.168.1.60",
        dst="192.168.1.10"
    ) / UDP()

    resultado = detector.analizar(paquete)

    if resultado:
        alerta = resultado

    time.sleep(0.001)

print("Resultado:", alerta)

assert alerta is not None
assert alerta["paquetes_detectados"] >= 10


# ESCENARIO 3: tráfico normal
print("\n--- ESCENARIO 3: tráfico normal ---")

detector_normal = DetectorTraficoAnormal(
    limite_pps=100,
    minimo_paquetes=10
)

alerta = None

for _ in range(15):
    paquete = IP(
        src="192.168.1.70",
        dst="192.168.1.10"
    ) / UDP()

    resultado = detector_normal.analizar(paquete)

    if resultado:
        alerta = resultado

    time.sleep(0.1)

print("Resultado:", alerta)

assert alerta is None


print("\nVALIDACION DEL DETECTOR: CORRECTA")
print("==============================================")
