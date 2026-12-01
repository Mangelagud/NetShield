
import time
from collections import defaultdict, deque


class DetectorPersistenciaTrafico:

    def __init__(
        self,
        intervalo_maximo=15,
        umbral_persistente=3,
        umbral_critico=5
    ):

        self.intervalo_maximo = intervalo_maximo
        self.umbral_persistente = umbral_persistente
        self.umbral_critico = umbral_critico

        # Historial independiente por flujo de red
        self.eventos = defaultdict(deque)

    def analizar(self, alerta, ahora=None):

        if not alerta:
            return None

        if alerta.get("tipo") != "TRAFICO_ANORMAL":
            return None

        origen = alerta.get("ip_origen")
        destino = alerta.get("ip_destino")

        if not destino:
            return None

        if ahora is None:
            ahora = time.monotonic()

        # Identificar protocolo y puertos
        protocolo = alerta.get("protocolo")
        puerto_origen = alerta.get("puerto_origen")
        puerto_destino = alerta.get("puerto_destino")

        if isinstance(protocolo, str):
            protocolo = protocolo.upper()

        # Identificar cada flujo independientemente
        conexion = (
            origen,
            destino,
            protocolo,
            puerto_origen,
            puerto_destino
        )

        registros = self.eventos[conexion]

        # Reiniciar si transcurrió demasiado tiempo
        # desde la alerta anterior del mismo flujo
        if (
            registros
            and ahora - registros[0] > self.intervalo_maximo
        ):
            registros.clear()

        # Registrar la nueva alerta
        registros.appendleft(ahora)

        cantidad = len(registros)

        # Clasificar persistencia
        if cantidad >= self.umbral_critico:
            estado = "ANOMALIA_CRITICA"

        elif cantidad >= self.umbral_persistente:
            estado = "ANOMALIA_PERSISTENTE"

        elif cantidad == 2:
            estado = "ANOMALIA_EN_OBSERVACION"

        else:
            estado = "RAFAGA_PUNTUAL"

        # Tiempo entre la primera y última alerta
        duracion = registros[0] - registros[-1]

        return {
            "tipo": "CLASIFICACION_PERSISTENCIA",
            "ip_origen": origen,
            "ip_destino": destino,
            "protocolo": protocolo,
            "puerto_origen": puerto_origen,
            "puerto_destino": puerto_destino,
            "estado": estado,
            "alertas_repetidas": cantidad,
            "duracion_segundos": round(duracion, 2)
        }
