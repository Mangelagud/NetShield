
from detection.ml_predictor import DetectorAnomaliasML


detector = DetectorAnomaliasML()


# Ejemplo de tráfico con valores similares
# a los observados durante la recolección normal.


trafico_normal = {
    "paquetes": 840,
    "paquetes_por_segundo": 167,
    "bytes_totales": 690352,
    "bytes_por_segundo": 136788,
    "tamano_promedio": 785,
    "tcp": 23,
    "udp": 93,
    "icmp": 0,
    "puertos_destino_unicos": 7,
    "paquetes_syn": 0
}



# Ejemplo artificial de tráfico muy elevado.
# Se utiliza solamente para comprobar el funcionamiento.

trafico_inusual = {
    "paquetes": 10000,
    "paquetes_por_segundo": 2000,
    "bytes_totales": 10000000,
    "bytes_por_segundo": 2000000,
    "tamano_promedio": 1000,
    "tcp": 9500,
    "udp": 400,
    "icmp": 100,
    "puertos_destino_unicos": 500,
    "paquetes_syn": 3000
}


print("\n========== PRUEBA DE MACHINE LEARNING ==========")

print("\nAnalizando tráfico normal:")

resultado = detector.analizar(trafico_normal)

print(resultado)


print("\nAnalizando tráfico inusual:")

resultado = detector.analizar(trafico_inusual)

print(resultado)


print("\nPRUEBA FINALIZADA")
