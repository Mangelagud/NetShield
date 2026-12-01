
from scapy.all import IP, TCP, UDP, ICMP

from detection.ml_anomaly_detector import extraer_caracteristicas


paquetes = [

    IP(src="192.168.1.10", dst="192.168.1.20") /
    TCP(sport=5000, dport=80, flags="S"),

    IP(src="192.168.1.10", dst="192.168.1.20") /
    TCP(sport=5001, dport=443, flags="A"),

    IP(src="192.168.1.15", dst="192.168.1.20") /
    UDP(sport=6000, dport=53),

    IP(src="192.168.1.15", dst="192.168.1.20") /
    ICMP()
]

resultado = extraer_caracteristicas(
    paquetes,
    duracion_segundos=2
)

print("\n========== PRUEBA DE CARACTERISTICAS ==========")

for nombre, valor in resultado.items():
    print(f"{nombre}: {valor}")

print("\n========== VALIDACIONES ==========")

assert resultado["paquetes"] == 4
assert resultado["tcp"] == 2
assert resultado["udp"] == 1
assert resultado["icmp"] == 1
assert resultado["paquetes_syn"] == 1
assert resultado["puertos_destino_unicos"] == 3

assert resultado["paquetes_por_segundo"] == 2

print("Todas las validaciones fueron superadas.")
