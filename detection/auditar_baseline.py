
import csv

ARCHIVO = "detection/traffic_baseline.csv"

with open(ARCHIVO, "r", newline="", encoding="utf-8") as archivo:
    registros = list(csv.DictReader(archivo))

print("\n========== INSPECCION DE VENTANAS ==========")

for numero, registro in enumerate(registros, start=1):

    pps = float(registro["paquetes_por_segundo"])
    syn = int(float(registro["paquetes_syn"]))

    if pps > 700 or syn >= 8:

        tcp = int(float(registro["tcp"]))
        udp = int(float(registro["udp"]))
        icmp = int(float(registro["icmp"]))

        print(f"\nRegistro: {numero}")
        print(f"PPS: {pps:.2f}")
        print(f"Paquetes: {registro['paquetes']}")
        print(f"TCP: {tcp}")
        print(f"UDP: {udp}")
        print(f"ICMP: {icmp}")
        print(f"SYN: {syn}")
        print(f"Puertos únicos: {registro['puertos_destino_unicos']}")

print("\n========== INSPECCION FINALIZADA ==========")
