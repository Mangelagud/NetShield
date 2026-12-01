
from collections import Counter

from scapy.all import sniff, IP, TCP, UDP, ICMP

from detection.ml_predictor import DetectorAnomaliasML
from detection.ml_anomaly_detector import (
    obtener_interfaz_scapy,
    extraer_caracteristicas,
    VENTANA_SEGUNDOS
)


def analizar_contexto(paquetes):
    """
    Obtiene información contextual de los paquetes capturados.
    No modifica las características utilizadas por el modelo ML.
    """

    ips_origen = Counter()
    ips_destino = Counter()
    protocolos = Counter()
    puertos_destino = Counter()

    for paquete in paquetes:

        if IP not in paquete:
            continue

        ip_origen = paquete[IP].src
        ip_destino = paquete[IP].dst

        ips_origen[ip_origen] += 1
        ips_destino[ip_destino] += 1

        if TCP in paquete:
            protocolos["TCP"] += 1
            puerto = paquete[TCP].dport
            puertos_destino[f"TCP/{puerto}"] += 1

        elif UDP in paquete:
            protocolos["UDP"] += 1
            puerto = paquete[UDP].dport
            puertos_destino[f"UDP/{puerto}"] += 1

        elif ICMP in paquete:
            protocolos["ICMP"] += 1

        else:
            protocolos["OTRO"] += 1

    return {
        "ips_origen": ips_origen,
        "ips_destino": ips_destino,
        "protocolos": protocolos,
        "puertos_destino": puertos_destino
    }


def mostrar_top(titulo, contador, limite=5):
    print(f"\n{titulo}")

    if not contador:
        print("Sin datos.")
        return

    for elemento, cantidad in contador.most_common(limite):
        print(f"{elemento}: {cantidad} paquetes")


def mostrar_contexto(paquetes):
    contexto = analizar_contexto(paquetes)

    print("\n--- CONTEXTO DE RED DE LA ANOMALIA ---")

    mostrar_top(
        "IP DE ORIGEN MAS FRECUENTES:",
        contexto["ips_origen"]
    )

    mostrar_top(
        "IP DE DESTINO MAS FRECUENTES:",
        contexto["ips_destino"]
    )

    mostrar_top(
        "PROTOCOLOS DETECTADOS:",
        contexto["protocolos"]
    )

    mostrar_top(
        "PUERTOS DE DESTINO MAS UTILIZADOS:",
        contexto["puertos_destino"]
    )


def mostrar_caracteristicas(caracteristicas):
    print("\n--- CARACTERISTICAS DE LA VENTANA ---")

    for nombre, valor in caracteristicas.items():
        print(f"{nombre}: {valor}")


def iniciar_prueba():

    detector = DetectorAnomaliasML()

    nombre, ip_local, red, interfaz = obtener_interfaz_scapy()

    print("\n========== NETSHIELD - ML EN VIVO ==========")

    print("Interfaz Windows:", nombre)
    print("Interfaz Scapy:", interfaz)
    print("IP local:", ip_local)
    print("Red:", red)

    print(
        f"\nAnalizando tráfico en ventanas de "
        f"{VENTANA_SEGUNDOS} segundos."
    )

    print("Presiona CTRL + C para detener.\n")

    numero_ventana = 0
    total_normales = 0
    total_anomalias = 0

    try:

        while True:

            paquetes = sniff(
                iface=interfaz,
                filter="ip",
                timeout=VENTANA_SEGUNDOS,
                store=True
            )

            caracteristicas = extraer_caracteristicas(
                paquetes,
                duracion_segundos=VENTANA_SEGUNDOS
            )

            resultado = detector.analizar(caracteristicas)

            numero_ventana += 1

            if resultado["estado"] == "ANOMALO":
                total_anomalias += 1
            else:
                total_normales += 1

            print(
                f"Ventana {numero_ventana} | "
                f"Paquetes: {caracteristicas['paquetes']} | "
                f"Estado ML: {resultado['estado']} | "
                f"Puntuacion: {resultado['puntuacion']}"
            )

            if resultado["estado"] == "ANOMALO":

                print(
                    "\n========== ALERTA DE MACHINE LEARNING =========="
                )

                print("Tipo:", resultado["tipo"])
                print("Puntuacion:", resultado["puntuacion"])

                mostrar_caracteristicas(caracteristicas)

                mostrar_contexto(paquetes)

                print("\nRevisar comportamiento del trafico.")
                print("=================================================\n")

    except KeyboardInterrupt:

        print("\n========== RESUMEN DE LA PRUEBA ==========")

        print("Ventanas analizadas:", numero_ventana)
        print("Ventanas normales:", total_normales)
        print("Anomalias detectadas:", total_anomalias)

        if numero_ventana > 0:
            porcentaje = (
                total_anomalias / numero_ventana
            ) * 100

            print(
                "Porcentaje de anomalias:",
                round(porcentaje, 2),
                "%"
            )

        print("\nPrueba de Machine Learning detenida.")

    except Exception as error:

        print("\nError durante la prueba:", error)


if __name__ == "__main__":
    iniciar_prueba()
