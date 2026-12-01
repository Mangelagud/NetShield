
import csv
from statistics import median

ARCHIVO = "detection/traffic_baseline.csv"

CARACTERISTICAS = [
    "paquetes",
    "paquetes_por_segundo",
    "bytes_totales",
    "bytes_por_segundo",
    "tamano_promedio",
    "tcp",
    "udp",
    "icmp",
    "puertos_destino_unicos",
    "paquetes_syn"
]

with open(ARCHIVO, newline="", encoding="utf-8") as archivo:
    lector = csv.DictReader(archivo)
    registros = list(lector)

print("\n========== ANALISIS BASELINE LAN ==========")
print("Registros:", len(registros))

for caracteristica in CARACTERISTICAS:

    valores = [
        float(registro[caracteristica])
        for registro in registros
    ]

    print(f"\n{caracteristica}")
    print("Minimo:", round(min(valores), 2))
    print("Mediana:", round(median(valores), 2))
    print("Promedio:", round(sum(valores) / len(valores), 2))
    print("Maximo:", round(max(valores), 2))
