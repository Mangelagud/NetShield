
from detection.threat_correlation import MotorCorrelacionAmenazas


motor = MotorCorrelacionAmenazas()

print("\n========== PRUEBA DE CORRELACION ==========")

eventos = [
    {
        "tipo": "TRAFICO_ANORMAL",
        "ip_origen": "192.168.1.50",
        "ip_destino": "192.168.1.41",
        "paquetes_por_segundo": 800
    },
    {
        "tipo": "CLASIFICACION_PERSISTENCIA",
        "ip_origen": "192.168.1.50",
        "ip_destino": "192.168.1.41",
        "estado": "ANOMALIA_PERSISTENTE"
    },
    {
        "tipo": "TRAFICO_ANORMAL",
        "ip_origen": "192.168.1.50",
        "ip_destino": "192.168.1.41",
        "paquetes_por_segundo": 900
    }
]

for i, evento in enumerate(eventos):

    resultado = motor.analizar(evento, ahora=100 + i)

    print("\nEvento:", i + 1)
    print("Resultado:", resultado)

print("\n==========================================")
