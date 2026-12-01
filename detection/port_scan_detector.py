
import time
from collections import defaultdict, deque

from scapy.all import IP, TCP


class DetectorEscaneoPuertos:

    def __init__(self, limite_puertos=8, ventana_segundos=10):
        self.limite_puertos = limite_puertos
        self.ventana_segundos = ventana_segundos

        self.intentos = defaultdict(deque)

    def analizar(self, paquete):

        if IP not in paquete or TCP not in paquete:
            return None

        tcp = paquete[TCP]

        # Detectar únicamente paquetes SYN iniciales
        if not (tcp.flags & 0x02) or (tcp.flags & 0x10):
            return None

        origen = paquete[IP].src
        destino = paquete[IP].dst
        puerto = tcp.dport

        ahora = time.monotonic()
        clave = (origen, destino)

        registros = self.intentos[clave]
        registros.append((ahora, puerto))

        # Eliminar intentos fuera de la ventana temporal
        while registros and ahora - registros[0][0] > self.ventana_segundos:
            registros.popleft()

        puertos = {p for _, p in registros}

        if len(puertos) >= self.limite_puertos:

            return {
                "tipo": "ESCANEO_DE_PUERTOS",
                "ip_origen": origen,
                "ip_destino": destino,
                "puertos_detectados": sorted(puertos),
                "cantidad_puertos": len(puertos)
            }

        return None
