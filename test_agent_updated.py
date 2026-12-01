
from agent.agent import AgenteNetShield

agente = AgenteNetShield()

alerta = {
    "tipo": "CORRELACION_AMENAZA",
    "ip_origen": "192.168.1.50",
    "ip_destino": "192.168.1.41",
    "nivel_riesgo": "ALTO",
    "puntuacion_riesgo": 45,
    "senales_detectadas": [
        "TRAFICO_ANORMAL",
        "CLASIFICACION_PERSISTENCIA"
    ],
    "estado_persistencia": "ANOMALIA_PERSISTENTE",
    "eventos_correlacionados": 3,
    "ventana_segundos": 30
}

resultado = agente.procesar_alerta(alerta)

print("\n========== PRUEBA AGENTE ==========")
print("IP origen:", resultado["ip_origen"])
print("IP destino:", resultado["ip_destino"])
print("Riesgo:", resultado["nivel_riesgo"])
print("Puntuación:", resultado["puntuacion_riesgo"])
print("Persistencia:", resultado["estado_persistencia"])
print("Ventana:", resultado["ventana_segundos"])
print("==================================")

agente.mostrar_estadisticas()
