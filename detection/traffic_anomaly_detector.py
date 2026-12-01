
import time
from collections import defaultdict, deque

from scapy.all import IP, TCP, UDP, ICMP


class DetectorTraficoAnormal:

    def __init__(
        self,
        limite_pps=300,
        ventana_segundos=5,
        tiempo_entre_alertas=10,
        minimo_paquetes=20
    ):

        self.limite_pps = limite_pps
        self.ventana_segundos = ventana_segundos
        self.tiempo_entre_alertas = tiempo_entre_alertas
        self.minimo_paquetes = minimo_paquetes

        # Registros independientes por comunicación
        self.registros = defaultdict(deque)

        # Control de alertas por comunicación
        self.ultima_alerta = {}

    def analizar(self, paquete):

        if IP not in paquete:
            return None

        origen = paquete[IP].src
        destino = paquete[IP].dst

        # Identificar protocolo y puertos
        if TCP in paquete:
            protocolo = "TCP"
            puerto_origen = paquete[TCP].sport
            puerto_destino = paquete[TCP].dport

        elif UDP in paquete:
            protocolo = "UDP"
            puerto_origen = paquete[UDP].sport
            puerto_destino = paquete[UDP].dport

        elif ICMP in paquete:
            protocolo = "ICMP"
            puerto_origen = None
            puerto_destino = None

        else:
            protocolo = "OTRO"
            puerto_origen = None
            puerto_destino = None

        conexion = (
            origen,
            destino,
            protocolo,
            puerto_origen,
            puerto_destino
        )

        ahora = time.monotonic()
        tamano = len(paquete)

        registros = self.registros[conexion]

        registros.append((ahora, tamano))

        # Eliminar paquetes fuera de la ventana temporal
        while (
            registros
            and ahora - registros[0][0] > self.ventana_segundos
        ):
            registros.popleft()

        cantidad = len(registros)

        if cantidad < self.minimo_paquetes:
            return None

        # Calcular tiempo transcurrido
        tiempo_transcurrido = (
            registros[-1][0] - registros[0][0]
        )

        if tiempo_transcurrido <= 0:
            return None

        paquetes_por_segundo = (
            (cantidad - 1) / tiempo_transcurrido
        )

        if paquetes_por_segundo < self.limite_pps:
            return None

        # Control de alertas repetidas
        ultima = self.ultima_alerta.get(conexion)

        if (
            ultima is not None
            and ahora - ultima < self.tiempo_entre_alertas
        ):
            return None

        self.ultima_alerta[conexion] = ahora

        bytes_totales = sum(
            tamano_paquete
            for _, tamano_paquete in registros
        )

        return {
            "tipo": "TRAFICO_ANORMAL",
            "ip_origen": origen,
            "ip_destino": destino,
            "protocolo": protocolo,
            "puerto_origen": puerto_origen,
            "puerto_destino": puerto_destino,
            "paquetes_detectados": cantidad,
            "paquetes_por_segundo": round(
                paquetes_por_segundo, 2
            ),
            "bytes_detectados": bytes_totales,
            "bytes_promedio_paquete": round(
                bytes_totales / cantidad, 2
            ),
            "ventana_medida": round(
                tiempo_transcurrido, 4
            )
        }
