
import time
from collections import defaultdict, deque


class MotorCorrelacionAmenazas:

    def __init__(self, ventana_segundos=30, puntuacion_minima=15):

        self.ventana_segundos = ventana_segundos

        # Puntuacion minima para registrar una correlacion.
        # Las correlaciones por debajo de este valor (p. ej. una sola
        # senal de 10 puntos sin persistencia ni otras senales) se
        # descartan por considerarse ruido / falso positivo.
        self.puntuacion_minima = puntuacion_minima

        # Historial independiente por origen y destino
        self.eventos = defaultdict(deque)

        # Umbrales de riesgo
        self.umbral_medio = 20
        self.umbral_alto = 40
        self.umbral_critico = 65

    # ======================================
    # ASIGNAR PUNTOS SEGUN EL EVENTO
    # ======================================

    def calcular_puntos(self, alerta):

        tipo = alerta.get("tipo")

        if tipo == "TRAFICO_ANORMAL":

            pps = alerta.get("paquetes_por_segundo", 0)

            if pps >= 1500:
                return 40
            elif pps >= 700:
                return 30
            elif pps >= 300:
                return 20
            else:
                return 10

        elif tipo == "CLASIFICACION_PERSISTENCIA":

            estado = alerta.get("estado")

            puntos_persistencia = {
                "RAFAGA_PUNTUAL": 0,
                "ANOMALIA_EN_OBSERVACION": 5,
                "ANOMALIA_PERSISTENTE": 15,
                "ANOMALIA_CRITICA": 25
            }

            return puntos_persistencia.get(estado, 0)

        elif tipo == "ESCANEO_DE_PUERTOS":
            return 20

        elif tipo == "POSIBLE_FUERZA_BRUTA":
            return 30

        elif tipo == "ANOMALIA_ML":
            return 25

        return 0

    # ======================================
    # DETERMINAR NIVEL DE RIESGO
    # ======================================

    def determinar_riesgo(self, puntuacion):

        if puntuacion >= self.umbral_critico:
            return "CRITICO"
        elif puntuacion >= self.umbral_alto:
            return "ALTO"
        elif puntuacion >= self.umbral_medio:
            return "MEDIO"
        else:
            return "BAJO"

    # ======================================
    # CORRELACION DE EVENTOS
    # ======================================

    def analizar(self, alerta, ahora=None):

        if not alerta:
            return None

        if ahora is None:
            ahora = time.monotonic()

        tipo = alerta.get("tipo")
        puntos = self.calcular_puntos(alerta)

        if puntos <= 0:
            return None

        origen = alerta.get("ip_origen")
        destino = alerta.get("ip_destino")

        # Las alertas sin destino se agrupan en RED_LOCAL.
        # Esto permite recibir anomalías ML sin inventar una IP.
        destino_clave = destino or "RED_LOCAL"

        # Identificar cada comunicación por origen y destino.
        # Las alertas ML sin IP quedan en un grupo independiente.
        conexion = (origen, destino_clave)

        registros = self.eventos[conexion]

        # ==================================
        # ELIMINAR EVENTOS FUERA DE VENTANA
        # ==================================

        while (
            registros
            and ahora - registros[0]["tiempo"] > self.ventana_segundos
        ):
            registros.popleft()

        # ==================================
        # REGISTRAR EVENTO
        # ==================================

        evento = {
        "tiempo": ahora,
        "tipo": tipo,
        "puntos": puntos,
        "ip_origen": origen,
        "ip_destino": destino,

        "estado_persistencia": alerta.get(
            "estado",
            alerta.get("estado_persistencia")
        ),

        "alertas_repetidas": alerta.get(
            "alertas_repetidas", 0
        ),

        "duracion_segundos": alerta.get(
            "duracion_segundos", 0
        )
    }

        registros.append(evento)

        # ==================================
        # EVITAR SUMAR REPETIDAMENTE
        # LA MISMA CATEGORIA DE SEÑAL
        # ==================================

        puntos_por_tipo = {}

        for registro in registros:

            tipo_evento = registro["tipo"]

            puntos_por_tipo[tipo_evento] = max(
                puntos_por_tipo.get(tipo_evento, 0),
                registro["puntos"]
            )

        puntuacion = min(sum(puntos_por_tipo.values()), 100)

        # ==================================
        # DESCARTAR CORRELACIONES DE RUIDO
        # ==================================
        # Si la puntuacion no alcanza el minimo configurado, se trata
        # de una senal aislada de bajo peso (tipico falso positivo) y
        # no se genera alerta de correlacion.

        if puntuacion < self.puntuacion_minima:
            return None

        riesgo = self.determinar_riesgo(puntuacion)

        # Señales únicas
        senales = list(puntos_por_tipo.keys())

        # ==================================
        # RECUPERAR ESTADO DE PERSISTENCIA
        # ==================================

        estado_persistencia = None
        alertas_repetidas = 0
        duracion_segundos = 0

        for registro in reversed(registros):

            if registro["estado_persistencia"]:

                estado_persistencia = registro["estado_persistencia"]

                alertas_repetidas = registro["alertas_repetidas"]

                duracion_segundos = registro["duracion_segundos"]

                break

        # ==================================
        # RESULTADO DE CORRELACION
        # ==================================

        return {
            "tipo": "CORRELACION_AMENAZA",
            "ip_origen": origen,
            "ip_destino": destino,
            "puntuacion_riesgo": puntuacion,
            "nivel_riesgo": riesgo,
            "senales_detectadas": senales,
            "estado_persistencia": estado_persistencia,
            "eventos_correlacionados": len(registros),
            "ventana_segundos": self.ventana_segundos,
            "alertas_repetidas": alertas_repetidas,
            "duracion_segundos": duracion_segundos
        }
