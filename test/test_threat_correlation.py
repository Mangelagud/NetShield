
from detection.threat_correlation import MotorCorrelacionAmenazas


motor = MotorCorrelacionAmenazas(ventana_segundos=30)


print("\n========== PRUEBA MOTOR DE CORRELACION ==========")


# ======================================
# ESCENARIO 1: TRAFICO AISLADO
# ======================================

print("\n--- ESCENARIO 1: TRAFICO AISLADO ---")

alerta_trafico = {
    "tipo": "TRAFICO_ANORMAL",
    "ip_destino": "192.168.1.10",
    "paquetes_por_segundo": 800,
}

resultado = motor.analizar(
    alerta_trafico,
    ahora=100
)

print(resultado)


# ======================================
# ESCENARIO 2: ANOMALIA PERSISTENTE
# ======================================

print("\n--- ESCENARIO 2: PERSISTENCIA ---")

alerta_persistencia = {
    "tipo": "CLASIFICACION_PERSISTENCIA",
    "ip_destino": "192.168.1.20",
    "estado": "ANOMALIA_PERSISTENTE"
}

resultado = motor.analizar(
    alerta_persistencia,
    ahora=105
)

print(resultado)


# ======================================
# ESCENARIO 3: CORRELACION DE SEÑALES
# ======================================

print("\n--- ESCENARIO 3: CORRELACION MULTIPLE ---")

ip_objetivo = "192.168.1.30"

eventos = [

    {
        "tipo": "TRAFICO_ANORMAL",
        "ip_destino": ip_objetivo,
        "paquetes_por_segundo": 800
    },

    {
        "tipo": "CLASIFICACION_PERSISTENCIA",
        "ip_destino": ip_objetivo,
        "estado": "ANOMALIA_PERSISTENTE"
    },

    {
        "tipo": "ANOMALIA_ML",
        "ip_destino": ip_objetivo,
        "estado": "ANOMALO",
        "puntuacion": -0.15
    }
]

for i, alerta in enumerate(eventos):

    resultado = motor.analizar(
        alerta,
        ahora=110 + i
    )

    print("\nEvento:", i + 1)

    if resultado is None:
        print("Descartado por el umbral anti-ruido (sin correlacion).")
        continue

    print("Puntuacion:", resultado["puntuacion_riesgo"])
    print("Riesgo:", resultado["nivel_riesgo"])
    print("Senales:", resultado["senales_detectadas"])
    print(
        "Eventos correlacionados:",
        resultado["eventos_correlacionados"]
    )


print("\n========== PRUEBA FINALIZADA ==========")
