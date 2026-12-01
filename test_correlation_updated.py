
from detection.threat_correlation import MotorCorrelacionAmenazas


motor = MotorCorrelacionAmenazas(ventana_segundos=30)

print("\n========== PRUEBA DE CORRELACION ==========")

# ======================================
# DISPOSITIVO 1
# ======================================

alerta_1 = {
    "tipo": "TRAFICO_ANORMAL",
    "ip_origen": "192.168.1.50",
    "ip_destino": "192.168.1.10",
    "paquetes_por_segundo": 800
}

resultado_1 = motor.analizar(alerta_1, ahora=1)

print("\nDispositivo 1 - Trafico anormal:")
print(resultado_1)

# ======================================
# DISPOSITIVO 1 - PERSISTENCIA
# ======================================

alerta_2 = {
    "tipo": "CLASIFICACION_PERSISTENCIA",
    "ip_origen": "192.168.1.50",
    "ip_destino": "192.168.1.10",
    "estado": "ANOMALIA_PERSISTENTE"
}

resultado_2 = motor.analizar(alerta_2, ahora=2)

print("\nDispositivo 1 - Persistencia:")
print(resultado_2)

# ======================================
# DISPOSITIVO 2
# ======================================

alerta_3 = {
    "tipo": "TRAFICO_ANORMAL",
    "ip_origen": "192.168.1.60",
    "ip_destino": "192.168.1.10",
    "paquetes_por_segundo": 1500
}

resultado_3 = motor.analizar(alerta_3, ahora=3)

print("\nDispositivo 2 - Trafico anormal:")
print(resultado_3)

# ======================================
# MACHINE LEARNING SIN IP
# ======================================

alerta_ml = {
    "tipo": "ANOMALIA_ML",
    "puntuacion": -0.15
}

resultado_ml = motor.analizar(alerta_ml, ahora=4)

print("\nAnomalia de Machine Learning:")
print(resultado_ml)

print("\n========== PRUEBA FINALIZADA ==========")
