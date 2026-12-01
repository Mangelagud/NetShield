
import time
from collections import defaultdict, deque

from scapy.all import IP, TCP


class DetectorFuerzaBruta:

    def __init__(
        self,
        limite_intentos=10,
        ventana_segundos=30,
        tiempo_entre_alertas=15
    ):

        self.limite_intentos = limite_intentos
        self.ventana_segundos = ventana_segundos
        self.tiempo_entre_alertas = tiempo_entre_alertas

        self.intentos = defaultdict(deque)
        self.ultima_alerta = {}

    def analizar(self, paquete):

        if IP not in paquete or TCP not in paquete:
            return None

        tcp = paquete[TCP]

        # Considerar únicamente conexiones TCP SYN iniciales
        if not (tcp.flags & 0x02) or (tcp.flags & 0x10):
            return None

        ip_origen = paquete[IP].src
        ip_destino = paquete[IP].dst
        puerto_destino = tcp.dport

        ahora = time.monotonic()

        clave = (ip_origen, ip_destino, puerto_destino)

        registros = self.intentos[clave]

        registros.append(ahora)

        # Eliminar intentos fuera de la ventana temporal
        while (
            registros
            and ahora - registros[0] > self.ventana_segundos
        ):
            registros.popleft()

        cantidad = len(registros)

        if cantidad < self.limite_intentos:
            return None

        ultima = self.ultima_alerta.get(clave, 0)

        if ahora - ultima < self.tiempo_entre_alertas:
            return None

        self.ultima_alerta[clave] = ahora

        return {
            "tipo": "POSIBLE_FUERZA_BRUTA",
            "ip_origen": ip_origen,
            "ip_destino": ip_destino,
            "puerto_destino": puerto_destino,
            "intentos_detectados": cantidad
        }
