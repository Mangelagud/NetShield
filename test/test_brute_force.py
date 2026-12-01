
from scapy.all import IP, TCP

from detection.brute_force_detector import DetectorFuerzaBruta


detector = DetectorFuerzaBruta(
    limite_intentos=10,
    ventana_segundos=30
)

print("======================================")
print("       NETSHIELD - PRUEBA IDS")
print("        FUERZA BRUTA")
print("======================================")

resultado = None

for i in range(10):

    paquete = (
        IP(src="192.168.1.50", dst="192.168.1.24")
        / TCP(
            sport=50000 + i,
            dport=22,
            flags="S"
        )
    )

    print(f"Analizando intento de conexión {i + 1}...")

    resultado = detector.analizar(paquete)

    if resultado:
        print("\n¡ALERTA DE SEGURIDAD DETECTADA!")
        print(resultado)

assert resultado is not None, (
    "ERROR: No se detectó el comportamiento repetitivo."
)

print("\n======================================")
print("          PRUEBA SUPERADA")
print("======================================")
