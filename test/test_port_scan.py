
from scapy.all import IP, TCP
from detection.port_scan_detector import DetectorEscaneoPuertos

detector = DetectorEscaneoPuertos(
    limite_puertos=8,
    ventana_segundos=10
)

resultado = None

# Simular 8 intentos SYN hacia puertos diferentes
for puerto in [21, 22, 23, 25, 53, 80, 443, 8080]:

    paquete = (
        IP(src="192.168.1.50", dst="192.168.1.10")
        / TCP(sport=50000, dport=puerto, flags="S")
    )

    resultado = detector.analizar(paquete)

    if resultado:
        print("\n¡ALERTA DETECTADA!")
        print(resultado)

assert resultado is not None, "No se detectó el escaneo"

print("\nPRUEBA SUPERADA")
