
from detection.threat_correlation import MotorCorrelacionAmenazas
from agent.agent import AgenteNetShield


motor = MotorCorrelacionAmenazas(ventana_segundos=30)
agente = AgenteNetShield()

print("\n========== PRUEBA DE INTEGRACION ==========")

# Simular una alerta de persistencia
alerta_persistencia = {
    "tipo": "CLASIFICACION_PERSISTENCIA",
    "ip_origen": "192.168.1.50",
    "ip_destino": "192.168.1.10",
    "estado": "ANOMALIA_PERSISTENTE",
    "alertas_repetidas": 3,
    "duracion_segundos": 20
}

# Enviar al motor de correlación
resultado_correlacion = motor.analizar(
    alerta_persistencia,
    ahora=100
)

print("\n--- RESULTADO DE CORRELACION ---")
print(resultado_correlacion)

# Enviar resultado al agente
resultado_agente = agente.procesar_alerta(
    resultado_correlacion
)

print("\n--- RESULTADO FINAL DEL AGENTE ---")
print(resultado_agente)

print("\n========== VALIDACION ==========")

assert resultado_agente["estado_persistencia"] == "ANOMALIA_PERSISTENTE"

assert resultado_agente["alertas_repetidas"] == 3

assert resultado_agente["duracion_segundos"] == 20

assert resultado_agente["nivel_riesgo"] == "BAJO"

print("Estado de persistencia: CORRECTO")
print("Alertas repetidas: CORRECTO")
print("Duracion: CORRECTA")
print("Transferencia al agente: CORRECTA")
print("================================")
