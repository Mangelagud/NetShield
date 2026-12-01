
import time

from scapy.all import IP, TCP

from detection.traffic_anomaly_detector import (
    DetectorTraficoAnormal
)


def crear_paquete():

    return (
        IP(src="192.168.1.50", dst="192.168.1.10")
        / TCP(sport=50000, dport=80, flags="S")
    )


print("======================================")
print("       NETSHIELD - PRUEBA IDS")
print("       TRAFICO ANORMAL")
print("======================================")


# ======================================
# ESCENARIO 1: TRAFICO NORMAL
# ======================================

print("\n[1] Probando trafico normal...")

detector_normal = DetectorTraficoAnormal(
    limite_pps=100,
    ventana_segundos=5
)

paquete = crear_paquete()

alerta_normal = None

for i in range(5):

    alerta_normal = detector_normal.analizar(paquete)

    time.sleep(0.3)

assert alerta_normal is None, (
    "ERROR: Se detecto una alerta con trafico normal."
)

print("Resultado: Sin alertas.")


# ======================================
# ESCENARIO 2: RAFAGA PUNTUAL
# ======================================

print("\n[2] Probando rafaga puntual...")

detector_rafaga = DetectorTraficoAnormal(
    limite_pps=100,
    ventana_segundos=5
)

alerta_rafaga = None

for i in range(600):

    alerta_rafaga = detector_rafaga.analizar(paquete)

    if alerta_rafaga:
        break

assert alerta_rafaga is not None, (
    "ERROR: No se detecto la rafaga."
)

print("Resultado: Rafaga detectada.")
print(alerta_rafaga)


# ======================================
# ESCENARIO 3: TRAFICO PERSISTENTE
# ======================================

print("\n[3] Preparando prueba de persistencia...")

print(
    "Este escenario se implementara en la siguiente mejora."
)


print("\n======================================")
print("       PRUEBAS COMPLETADAS")
print("======================================")
