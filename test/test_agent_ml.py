
from agent.agent import AgenteNetShield

agente = AgenteNetShield()

alerta_ml = {
    "tipo": "ANOMALIA_ML",
    "estado": "ANOMALO",
    "puntuacion": -0.0938
}

print("\n========== PRUEBA DE AGENTE + ML ==========")

resultado = agente.procesar_alerta(alerta_ml)

print("\n========== ESTADISTICAS ==========")

print("Alertas procesadas:", agente.alertas_procesadas)

print(
    "Anomalias ML detectadas:",
    agente.amenazas_detectadas["ANOMALIA_ML"]
)

print("\nResultado:", resultado)

print("\nPRUEBA FINALIZADA")
