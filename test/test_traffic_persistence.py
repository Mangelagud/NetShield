
from detection.traffic_persistence_detector import (
    DetectorPersistenciaTrafico
)


detector = DetectorPersistenciaTrafico()

alerta = {
    "tipo": "TRAFICO_ANORMAL",
    "ip_destino": "192.168.1.10",
    "paquetes_detectados": 150,
    "paquetes_por_segundo": 150,
    "bytes_detectados": 12000
}

print("======================================")
print(" NETSHIELD - PRUEBA DE PERSISTENCIA")
print("======================================")


# Simular cinco alertas separadas por 10 segundos
for i in range(5):

    tiempo = 100 + (i * 10)

    resultado = detector.analizar(
        alerta,
        ahora=tiempo
    )

    print(f"\nEvento {i + 1}")
    print("Estado:", resultado["estado"])
    print("Alertas repetidas:", resultado["alertas_repetidas"])
    print("Duracion:", resultado["duracion_segundos"], "segundos")


print("\n======================================")
print(" PRUEBA DE PERSISTENCIA COMPLETADA")
print("======================================")
