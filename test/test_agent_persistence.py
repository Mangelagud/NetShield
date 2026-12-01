
from agent.agent import AgenteNetShield


agente = AgenteNetShield()

estados = [
    {
        "tipo": "CLASIFICACION_PERSISTENCIA",
        "ip_destino": "192.168.1.10",
        "estado": "RAFAGA_PUNTUAL",
        "alertas_repetidas": 1,
        "duracion_segundos": 0
    },
    {
        "tipo": "CLASIFICACION_PERSISTENCIA",
        "ip_destino": "192.168.1.10",
        "estado": "ANOMALIA_EN_OBSERVACION",
        "alertas_repetidas": 2,
        "duracion_segundos": 10
    },
    {
        "tipo": "CLASIFICACION_PERSISTENCIA",
        "ip_destino": "192.168.1.10",
        "estado": "ANOMALIA_PERSISTENTE",
        "alertas_repetidas": 3,
        "duracion_segundos": 20
    },
    {
        "tipo": "CLASIFICACION_PERSISTENCIA",
        "ip_destino": "192.168.1.10",
        "estado": "ANOMALIA_CRITICA",
        "alertas_repetidas": 5,
        "duracion_segundos": 40
    }
]

print("\n========== PRUEBA AGENTE + PERSISTENCIA ==========\n")

for alerta in estados:

    resultado = agente.procesar_alerta(alerta)

    print(
        "Resultado:",
        resultado["estado_persistencia"],
        "| Gravedad:",
        resultado["gravedad"],
        "| Decision:",
        resultado["decision"]
    )

agente.mostrar_estadisticas()

print("\nPrueba de integracion finalizada.")
