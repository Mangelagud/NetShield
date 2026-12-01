
from agent.agent import AgenteNetShield

agente = AgenteNetShield()

print("\n======================================")
print("       NETSHIELD - PRUEBA AGENTE")
print("======================================")

alerta = {
    "tipo": "ESCANEO_DE_PUERTOS",
    "ip_origen": "192.168.1.50",
    "ip_destino": "192.168.1.24",
    "cantidad_puertos": 8
}

resultado = agente.procesar_alerta(alerta)

assert resultado is not None
assert resultado["amenaza"] == "ESCANEO_DE_PUERTOS"
assert resultado["gravedad"] == "MEDIA"
assert resultado["decision"] == "GENERAR_ALERTA"

print("\n======================================")
print("          PRUEBA SUPERADA")
print("======================================")
