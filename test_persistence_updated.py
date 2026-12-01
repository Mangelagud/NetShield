
from detection.traffic_persistence_detector import DetectorPersistenciaTrafico


detector = DetectorPersistenciaTrafico()

print("\n========== PRUEBA DE PERSISTENCIA ==========")

alerta = {
    "tipo": "TRAFICO_ANORMAL",
    "ip_origen": "192.168.1.50",
    "ip_destino": "192.168.1.10"
}

# Simular cinco alertas de la misma comunicación
tiempos = [0, 5, 10, 15, 20]

for i, tiempo in enumerate(tiempos, start=1):

    resultado = detector.analizar(alerta, ahora=tiempo)

    print(f"\nAlerta {i}:")
    print(resultado)

# Comprobar que otro origen no se mezcle
alerta_diferente = {
    "tipo": "TRAFICO_ANORMAL",
    "ip_origen": "192.168.1.60",
    "ip_destino": "192.168.1.10"
}

resultado = detector.analizar(
    alerta_diferente,
    ahora=21
)

print("\nPrueba de origen diferente:")
print(resultado)

print("\n========== PRUEBA FINALIZADA ==========")
