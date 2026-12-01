
from storage.database import (
    inicializar_bd,
    guardar_alerta,
    consultar_ultimas_alertas
)


inicializar_bd()

alerta = {
    "amenaza": "CORRELACION_AMENAZA",
    "gravedad": "BAJA",
    "decision": "REGISTRAR_EVENTO",

    "ip_origen": "192.168.1.50",
    "ip_destino": "192.168.1.10",

    "estado_persistencia": "ANOMALIA_PERSISTENTE",

    "nivel_riesgo": "BAJO",
    "puntuacion_riesgo": 15,

    "senales_detectadas": [
        "CLASIFICACION_PERSISTENCIA"
    ],

    "eventos_correlacionados": 1,
    "alertas_repetidas": 3,
    "duracion_segundos": 20,

    "fecha": "2026-11-16 16:40:00",

    "accion": "SIMULACION - Sin bloqueo real",

    "ventana_segundos": 30
}


print("\n========== PRUEBA SQLITE ==========")

resultado = guardar_alerta(alerta)

print("Alerta guardada:", resultado)

ultimas = consultar_ultimas_alertas(1)

if ultimas:

    registro = ultimas[0]

    print("\n--- REGISTRO ALMACENADO ---")

    print("Tipo:", registro["tipo"])
    print("IP origen:", registro["ip_origen"])
    print("IP destino:", registro["ip_destino"])
    print("Nivel de riesgo:", registro["nivel_riesgo"])
    print("Puntuación:", registro["puntuacion"])

    print("Persistencia:", registro["estado_persistencia"])
    print("Alertas repetidas:", registro["alertas_repetidas"])
    print("Duración:", registro["duracion_segundos"])

    assert registro["estado_persistencia"] == "ANOMALIA_PERSISTENTE"
    assert registro["alertas_repetidas"] == 3
    assert registro["duracion_segundos"] == 20

    print("\nVALIDACION SQLITE: CORRECTA")

else:

    print("No se encontraron registros.")

print("==================================")
