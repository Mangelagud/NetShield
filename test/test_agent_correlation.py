
from agent.agent import AgenteNetShield
from detection.threat_correlation import MotorCorrelacionAmenazas


agente = AgenteNetShield()

motor = MotorCorrelacionAmenazas(
    ventana_segundos=30
)

ip_destino = "192.168.1.10"

print("\n========== PRUEBA AGENTE + CORRELACION ==========")


# --------------------------------------
# EVENTO 1: TRAFICO ANORMAL
# --------------------------------------

alerta_trafico = {
    "tipo": "TRAFICO_ANORMAL",
    "ip_destino": ip_destino,
    "paquetes_por_segundo": 800
}

resultado = motor.analizar(
    alerta_trafico,
    ahora=100
)

print("\nESCENARIO 1: TRAFICO ANORMAL")
print(resultado)

respuesta = agente.procesar_alerta(resultado)

if respuesta:
    print("Decision del agente:", respuesta["decision"])
else:
    print("Sin correlacion (descartado por el umbral anti-ruido).")


# --------------------------------------
# EVENTO 2: PERSISTENCIA
# --------------------------------------

alerta_persistencia = {
    "tipo": "CLASIFICACION_PERSISTENCIA",
    "ip_destino": ip_destino,
    "estado": "ANOMALIA_PERSISTENTE"
}

resultado = motor.analizar(
    alerta_persistencia,
    ahora=110
)

print("\nESCENARIO 2: PERSISTENCIA")
print(resultado)

respuesta = agente.procesar_alerta(resultado)

if respuesta:
    print("Decision del agente:", respuesta["decision"])
else:
    print("Sin correlacion (descartado por el umbral anti-ruido).")


# --------------------------------------
# EVENTO 3: ANOMALIA ML
# --------------------------------------

alerta_ml = {
    "tipo": "ANOMALIA_ML",
    "ip_destino": ip_destino,
    "puntuacion": -0.0938
}

resultado = motor.analizar(
    alerta_ml,
    ahora=120
)

print("\nESCENARIO 3: ANOMALIA ML")
print(resultado)

respuesta = agente.procesar_alerta(resultado)

if respuesta:
    print("Decision del agente:", respuesta["decision"])
else:
    print("Sin correlacion (descartado por el umbral anti-ruido).")


# --------------------------------------
# ESTADISTICAS FINALES
# --------------------------------------

agente.mostrar_estadisticas()

print("\n========== PRUEBA FINALIZADA ==========")
