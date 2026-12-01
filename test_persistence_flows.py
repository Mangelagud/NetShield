
from detection.traffic_persistence_detector import DetectorPersistenciaTrafico


detector = DetectorPersistenciaTrafico(
    intervalo_maximo=15,
    umbral_persistente=3,
    umbral_critico=5
)


def crear_alerta(protocolo, puerto_origen, puerto_destino):
    return {
        "tipo": "TRAFICO_ANORMAL",
        "ip_origen": "192.168.1.41",
        "ip_destino": "172.66.0.227",
        "protocolo": protocolo,
        "puerto_origen": puerto_origen,
        "puerto_destino": puerto_destino
    }


print("\n========== PRUEBA DE FLUJOS ==========")

# Cinco alertas UDP del mismo flujo
for tiempo in [0, 5, 10, 15, 20]:

    resultado = detector.analizar(
        crear_alerta("UDP", 49341, 443),
        ahora=tiempo
    )

    print(
        "UDP/443:",
        resultado["estado"],
        "| Repetidas:",
        resultado["alertas_repetidas"]
    )


# Primer evento TCP: debe comenzar desde cero
resultado = detector.analizar(
    crear_alerta("TCP", 49341, 443),
    ahora=21
)

print("\nTCP/443:")
print(resultado)


# Primer evento UDP en otro puerto
resultado = detector.analizar(
    crear_alerta("UDP", 49341, 80),
    ahora=22
)

print("\nUDP/80:")
print(resultado)


# UDP/443 después de una pausa superior a 15 segundos
resultado = detector.analizar(
    crear_alerta("UDP", 49341, 443),
    ahora=40
)

print("\nUDP/443 después de la pausa:")
print(resultado)


assert resultado["estado"] == "RAFAGA_PUNTUAL"
assert resultado["alertas_repetidas"] == 1

print("\nVALIDACION DE FLUJOS: CORRECTA")
