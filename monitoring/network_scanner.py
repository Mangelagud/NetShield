
import socket
import ipaddress
import subprocess
import json

from concurrent.futures import ThreadPoolExecutor
import psutil


def obtener_red_local():

    interfaces = psutil.net_if_addrs()

    for nombre, direcciones in interfaces.items():

        for direccion in direcciones:

            if direccion.family != socket.AF_INET:
                continue

            ip = direccion.address
            mascara = direccion.netmask

            if not mascara or ip.startswith(("127.", "169.254.")):
                continue

            red = ipaddress.IPv4Network(
                f"{ip}/{mascara}",
                strict=False
            )

            if red.num_addresses > 1024:
                continue

            return nombre, ip, red

    raise RuntimeError("No se encontró una interfaz de red válida.")


def comprobar_conectividad(ip):

    try:

        subprocess.run(
            ["ping", "-n", "1", "-w", "300", str(ip)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2
        )

    except subprocess.TimeoutExpired:
        pass


def obtener_tabla_arp():

    comando = (
        "Get-NetNeighbor -AddressFamily IPv4 "
        "| Select-Object IPAddress,LinkLayerAddress,State "
        "| ConvertTo-Json -Compress"
    )

    resultado = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            comando
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace"
    )

    if resultado.returncode != 0:
        raise RuntimeError(
            "No se pudo consultar la tabla ARP de Windows: "
            + resultado.stderr
        )

    if not resultado.stdout.strip():
        return []

    datos = json.loads(resultado.stdout)

    if isinstance(datos, dict):
        datos = [datos]

    return datos


def escanear_red():

    nombre, ip_local, red = obtener_red_local()

    print("\n========== NETSHIELD ==========")
    print(f"Interfaz: {nombre}")
    print(f"IP local: {ip_local}")
    print(f"Red detectada: {red}")

    print("\nConsultando dispositivos de la red...")

    # Consultar las direcciones de la subred
    direcciones = [
        str(ip)
        for ip in red.hosts()
        if str(ip) != ip_local
    ]

    # Generar tráfico para actualizar la caché ARP de Windows
    with ThreadPoolExecutor(max_workers=40) as executor:
        list(executor.map(comprobar_conectividad, direcciones))

    # Consultar tabla ARP
    registros = obtener_tabla_arp()

    dispositivos = {}

    for registro in registros:

        ip = registro.get("IPAddress")
        mac = registro.get("LinkLayerAddress", "")

        if not ip or not mac:
            continue

        try:
            direccion = ipaddress.IPv4Address(ip)

            if direccion not in red:
                continue

        except ipaddress.AddressValueError:
            continue

        if mac == "00-00-00-00-00-00":
            continue

        dispositivos[ip] = {
            "ip": ip,
            "mac": mac.replace("-", ":").upper()
        }

    # Incluir el propio computador
    dispositivos[ip_local] = {
        "ip": ip_local,
        "mac": "MAC LOCAL NO CONSULTADA"
    }

    print("\n========== NETSHIELD ==========")
    print("DISPOSITIVOS DETECTADOS")
    print("-" * 60)
    print(f"{'DIRECCIÓN IP':<22} {'DIRECCIÓN MAC':<30}")
    print("-" * 60)

    for dispositivo in sorted(
        dispositivos.values(),
        key=lambda d: ipaddress.IPv4Address(d["ip"])
    ):

        print(
            f"{dispositivo['ip']:<22}"
            f"{dispositivo['mac']:<30}"
        )

    print("-" * 60)
    print(f"Total encontrados: {len(dispositivos)}")

    return list(dispositivos.values())


if __name__ == "__main__":
    escanear_red()
