
import csv
import os
import time

from datetime import datetime
from scapy.all import sniff, IP, TCP, UDP, ICMP, get_if_list, get_if_addr

from monitoring.network_scanner import obtener_red_local


# ==========================================
# CONFIGURACION
# ==========================================

ARCHIVO_CSV = "detection/traffic_baseline.csv"

VENTANA_SEGUNDOS = 5

DURACION_CAPTURA_MINUTOS = 10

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


# ==========================================
# OBTENER INTERFAZ DE RED
# ==========================================

def obtener_interfaz_scapy():

    nombre, ip_local, red = obtener_red_local()

    for interfaz in get_if_list():

        try:

            if get_if_addr(interfaz) == ip_local:
                return nombre, ip_local, red, interfaz

        except Exception:
            continue

    raise RuntimeError(
        "No se encontró la interfaz de red correspondiente a la IP local."
    )


# ==========================================
# EXTRAER CARACTERISTICAS
# ==========================================


def extraer_caracteristicas(
    paquetes,
    duracion_segundos=VENTANA_SEGUNDOS
):

    cantidad = 0

    total_bytes = 0
    tcp = 0
    udp = 0
    icmp = 0
    syn = 0

    puertos_destino = set()

    duracion_segundos = max(duracion_segundos, 0.001)

    for paquete in paquetes:

        # Solo contabilizar paquetes IPv4.
        if IP not in paquete:
            continue

        cantidad += 1
        total_bytes += len(paquete)

        if TCP in paquete:

            tcp += 1

            puertos_destino.add(
                paquete[TCP].dport
            )

            flags = int(paquete[TCP].flags)

            # SYN inicial: SYN activo y ACK inactivo.
            if (flags & 0x02) and not (flags & 0x10):
                syn += 1

        elif UDP in paquete:

            udp += 1

            puertos_destino.add(
                paquete[UDP].dport
            )

        elif ICMP in paquete:

            icmp += 1

    promedio_bytes = (
        total_bytes / cantidad
        if cantidad > 0
        else 0
    )

    caracteristicas = {

        "paquetes": cantidad,

        "paquetes_por_segundo": (
            cantidad / duracion_segundos
        ),

        "bytes_totales": total_bytes,

        "bytes_por_segundo": (
            total_bytes / duracion_segundos
        ),

        "tamano_promedio": promedio_bytes,

        "tcp": tcp,

        "udp": udp,

        "icmp": icmp,

        "puertos_destino_unicos": len(puertos_destino),

        "paquetes_syn": syn
    }

    return caracteristicas



# ==========================================
# VALIDAR ARCHIVO CSV
# ==========================================

def preparar_archivo_csv():

    carpeta = os.path.dirname(ARCHIVO_CSV)

    if carpeta:
        os.makedirs(carpeta, exist_ok=True)

    if not os.path.exists(ARCHIVO_CSV):
        return 0

    if os.path.getsize(ARCHIVO_CSV) == 0:
        return 0

    with open(
        ARCHIVO_CSV,
        "r",
        newline="",
        encoding="utf-8"
    ) as archivo:

        lector = csv.reader(archivo)

        encabezados = next(lector, [])

        if encabezados != CARACTERISTICAS:

            raise ValueError(
                "El archivo CSV tiene encabezados diferentes "
                "a las 10 características esperadas. "
                "No se agregarán datos para evitar incompatibilidades."
            )

        registros = sum(1 for fila in lector if fila)

    return registros


# ==========================================
# GUARDAR CARACTERISTICAS
# ==========================================

def guardar_caracteristicas(caracteristicas):

    existe_archivo = (
        os.path.exists(ARCHIVO_CSV)
        and os.path.getsize(ARCHIVO_CSV) > 0
    )

    with open(
        ARCHIVO_CSV,
        "a",
        newline="",
        encoding="utf-8"
    ) as archivo:

        escritor = csv.DictWriter(
            archivo,
            fieldnames=CARACTERISTICAS
        )

        if not existe_archivo:
            escritor.writeheader()

        escritor.writerow(caracteristicas)


# ==========================================
# INICIAR RECOLECCION
# ==========================================

def iniciar_recoleccion():

    registros_anteriores = 0
    registros_nuevos = 0
    ventanas_vacias = 0

    try:

        nombre, ip_local, red, interfaz = obtener_interfaz_scapy()

        registros_anteriores = preparar_archivo_csv()

        print("\n========== NETSHIELD - RECOLECCION ML ==========")

        print("Interfaz Windows:", nombre)
        print("Interfaz Scapy:", interfaz)
        print("IP local:", ip_local)
        print("Red:", red)

        print("\nRegistros existentes:", registros_anteriores)

        print("\nDuración de la nueva captura:")
        print(DURACION_CAPTURA_MINUTOS, "minutos")

        print("\nIMPORTANTE:")
        print("- Utiliza normalmente tu computador.")
        print("- Navega por Internet.")
        print("- Reproduce videos si es habitual.")
        print("- Utiliza tus aplicaciones normalmente.")
        print("- Mantén conectados tus dispositivos habituales.")
        print("- No ejecutes ataques ni escaneos durante la captura.")

        print("\nLos nuevos datos se agregarán al CSV existente.")
        print("Los registros anteriores se conservarán.")

        input("\nPresiona ENTER para comenzar...")

        total_ventanas = (
            DURACION_CAPTURA_MINUTOS * 60
        ) // VENTANA_SEGUNDOS

        print("\nRecolectando tráfico...\n")

        for numero in range(total_ventanas):

            inicio = time.monotonic()

            paquetes = sniff(
                iface=interfaz,
                filter="ip",
                timeout=VENTANA_SEGUNDOS,
                store=True
            )

            duracion_real = time.monotonic() - inicio

            # No incluir ventanas sin tráfico.
            if not paquetes:

                ventanas_vacias += 1

                print(
                    f"Ventana {numero + 1}/{total_ventanas} | "
                    "Sin paquetes. No se registra."
                )

                continue

            caracteristicas = extraer_caracteristicas(
                paquetes,
                duracion_segundos=duracion_real
            )

            guardar_caracteristicas(caracteristicas)

            registros_nuevos += 1

            print(
                f"Ventana {numero + 1}/{total_ventanas} | "
                f"Paquetes: {caracteristicas['paquetes']} | "
                f"PPS: {caracteristicas['paquetes_por_segundo']:.2f} | "
                f"Bytes: {caracteristicas['bytes_totales']} | "
                f"TCP: {caracteristicas['tcp']} | "
                f"UDP: {caracteristicas['udp']} | "
                f"ICMP: {caracteristicas['icmp']}"
            )

    except KeyboardInterrupt:

        print("\nRecolección interrumpida por el usuario.")

    except Exception as error:

        print("\nError durante la captura:", error)
        return

    print("\n========== RESUMEN DE RECOLECCION ==========")

    print("Registros anteriores:", registros_anteriores)
    print("Nuevos registros:", registros_nuevos)

    print("Ventanas sin tráfico:", ventanas_vacias)

    print(
        "Total aproximado de registros:",
        registros_anteriores + registros_nuevos
    )

    print("Archivo:", ARCHIVO_CSV)

    print("\nRecolección finalizada.")


if __name__ == "__main__":
    iniciar_recoleccion()
