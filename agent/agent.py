
from datetime import datetime


class AgenteNetShield:

    def __init__(self, firewall=None):

        # Modulo de prevencion activa (IPS). Si no se proporciona,
        # el agente opera en modo deteccion (sin bloqueo real).
        self.firewall = firewall

        self.alertas_procesadas = 0

        self.amenazas_detectadas = {
            "ESCANEO_DE_PUERTOS": 0,
            "TRAFICO_ANORMAL": 0,
            "POSIBLE_FUERZA_BRUTA": 0,
            "ANOMALIA_ML": 0
        }

        self.clasificaciones_persistencia = {
            "RAFAGA_PUNTUAL": 0,
            "ANOMALIA_EN_OBSERVACION": 0,
            "ANOMALIA_PERSISTENTE": 0,
            "ANOMALIA_CRITICA": 0
        }

        # NUEVO: estadísticas de correlación
        self.niveles_riesgo = {
            "BAJO": 0,
            "MEDIO": 0,
            "ALTO": 0,
            "CRITICO": 0
        }

        print("Agente inteligente NetShield iniciado.")

    # ======================================
    # 1. PERCEPCION
    # ======================================

    def percibir(self, alerta):

        if not alerta:
            return None

        print("\n[AGENTE] Alerta recibida.")

        return alerta

    # ======================================
    # 2. ANALISIS
    # ======================================

    
    def analizar(self, alerta):

        tipo = alerta.get("tipo")

        estado_persistencia = alerta.get(
            "estado_persistencia",
            alerta.get("estado")
        )

        nivel_riesgo = alerta.get("nivel_riesgo")

        if tipo == "CORRELACION_AMENAZA":

            gravedad_por_riesgo = {
                "BAJO": "BAJA",
                "MEDIO": "MEDIA",
                "ALTO": "ALTA",
                "CRITICO": "CRITICA"
            }

            gravedad = gravedad_por_riesgo.get(
                nivel_riesgo,
                "DESCONOCIDA"
            )

        elif tipo == "ESCANEO_DE_PUERTOS":
            gravedad = "MEDIA"

        elif tipo in [
            "TRAFICO_ANORMAL",
            "POSIBLE_FUERZA_BRUTA",
            "ANOMALIA_ML"
        ]:
            gravedad = "ALTA"

        elif tipo == "CLASIFICACION_PERSISTENCIA":

            if estado_persistencia in [
                "RAFAGA_PUNTUAL",
                "ANOMALIA_EN_OBSERVACION"
            ]:
                gravedad = "MEDIA"

            elif estado_persistencia == "ANOMALIA_PERSISTENTE":
                gravedad = "ALTA"

            elif estado_persistencia == "ANOMALIA_CRITICA":
                gravedad = "CRITICA"

            else:
                gravedad = "DESCONOCIDA"

        else:
            gravedad = "DESCONOCIDA"

        analisis = {
            "tipo": tipo,
            "gravedad": gravedad,

            "ip_origen": alerta.get("ip_origen"),
            "ip_destino": alerta.get("ip_destino"),

            "puntuacion_ml": alerta.get("puntuacion"),

            "estado_persistencia": estado_persistencia,

            "nivel_riesgo": nivel_riesgo,
            "puntuacion_riesgo": alerta.get(
                "puntuacion_riesgo", 0
            ),

            "senales_detectadas": alerta.get(
                "senales_detectadas", []
            ),

            "eventos_correlacionados": alerta.get(
                "eventos_correlacionados", 0
            ),

            "ventana_segundos": alerta.get(
                "ventana_segundos", 0
            ),

            "alertas_repetidas": alerta.get(
                "alertas_repetidas", 0
            ),

            "duracion_segundos": alerta.get(
                "duracion_segundos", 0
            ),

            "fecha": datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            )
        }

        print("[AGENTE] Amenaza analizada.")
        print("[AGENTE] Gravedad:", gravedad)

        return analisis

    # ======================================
    # 3. DECISION
    # ======================================

    def decidir(self, analisis):

        gravedad = analisis["gravedad"]

        if gravedad == "BAJA":
            decision = "REGISTRAR_EVENTO"

        elif gravedad == "MEDIA":
            decision = "GENERAR_ALERTA"

        elif gravedad == "ALTA":
            decision = "ALERTA_PRIORITARIA"

        elif gravedad == "CRITICA":
            decision = "ALERTA_CRITICA"

        else:
            decision = "REGISTRAR_EVENTO"

        print("[AGENTE] Decision:", decision)

        return decision

    # ======================================
    # 4. ACCION
    # ======================================

    def actuar(self, analisis, decision):

        self.alertas_procesadas += 1

        tipo = analisis["tipo"]

        # Contabilizar amenazas individuales recibidas
        if tipo in self.amenazas_detectadas:
            self.amenazas_detectadas[tipo] += 1

        # Contabilizar las señales incluidas en una correlación
        for senal in analisis["senales_detectadas"]:

            if senal in self.amenazas_detectadas:
                self.amenazas_detectadas[senal] += 1

        estado = analisis["estado_persistencia"]

        if estado in self.clasificaciones_persistencia:
            self.clasificaciones_persistencia[estado] += 1

        # Actualizar estadísticas de correlación
        nivel = analisis["nivel_riesgo"]

        if (
            tipo == "CORRELACION_AMENAZA"
            and nivel in self.niveles_riesgo
        ):
            self.niveles_riesgo[nivel] += 1

        # ======================================
        # PREVENCION ACTIVA (IPS)
        # ======================================
        # Por defecto la accion es simulada. Si hay un firewall
        # configurado y el nivel de riesgo lo autoriza, se solicita
        # el bloqueo de la IP de origen. El propio firewall decide si
        # bloquea de verdad, simula o protege (lista blanca).

        accion = "SIMULACION - Sin bloqueo real"
        ip_origen = analisis["ip_origen"]

        if (
            self.firewall is not None
            and ip_origen
            and self.firewall.debe_bloquear(nivel)
        ):
            resultado_ips = self.firewall.bloquear_ip(
                ip_origen,
                motivo=f"Riesgo {nivel} - {tipo}"
            )

            estado_ips = resultado_ips["estado"]

            if estado_ips == "BLOQUEADA":
                accion = f"BLOQUEO REAL - IP {ip_origen} bloqueada"
            elif estado_ips == "YA_BLOQUEADA":
                accion = f"BLOQUEO REAL - IP {ip_origen} ya estaba bloqueada"
            elif estado_ips == "PROTEGIDA":
                accion = f"NO BLOQUEADA - IP {ip_origen} en lista blanca"
            elif estado_ips == "SIMULADA":
                accion = f"SIMULACION - Se bloquearia {ip_origen}"
            else:
                accion = f"ERROR DE BLOQUEO - {resultado_ips['detalle']}"

        resultado = {
            "amenaza": tipo,
            "gravedad": analisis["gravedad"],
            "decision": decision,
            "ip_origen": analisis["ip_origen"],
            "ip_destino": analisis["ip_destino"],
            "puntuacion_ml": analisis["puntuacion_ml"],
            "estado_persistencia": estado,
            "nivel_riesgo": nivel,
            "puntuacion_riesgo": analisis["puntuacion_riesgo"],
            "senales_detectadas": analisis["senales_detectadas"],
            "alertas_repetidas": analisis["alertas_repetidas"],
            "duracion_segundos": analisis["duracion_segundos"],
            "fecha": analisis["fecha"],
            "accion": accion,
            "ventana_segundos": analisis["ventana_segundos"],
            "eventos_correlacionados": analisis[
            "eventos_correlacionados"]
        }

        print("\n========== RESPUESTA DEL AGENTE ==========")
        print("Amenaza:", resultado["amenaza"])
        print("Gravedad:", resultado["gravedad"])
        print("Decision:", resultado["decision"])
        print("IP origen:", resultado["ip_origen"])
        print("IP destino:", resultado["ip_destino"])

        if tipo == "CORRELACION_AMENAZA":
            print("Nivel de riesgo:", resultado["nivel_riesgo"])
            print(
                "Puntuacion de riesgo:",
                resultado["puntuacion_riesgo"]
            )
            print(
                "Senales detectadas:",
                resultado["senales_detectadas"]
            )
            print(
                "Eventos correlacionados:",
                resultado["eventos_correlacionados"]
            )

        if resultado["puntuacion_ml"] is not None:
            print(
                "Puntuacion ML:",
                resultado["puntuacion_ml"]
            )

        if estado is not None:
            print("Persistencia:", estado)

        print("Accion:", resultado["accion"])
        print("==========================================\n")

        return resultado

    # ======================================
    # PROCESO COMPLETO DEL AGENTE
    # ======================================

    def procesar_alerta(self, alerta):

        alerta_recibida = self.percibir(alerta)

        if alerta_recibida is None:
            return None

        analisis = self.analizar(alerta_recibida)

        decision = self.decidir(analisis)

        return self.actuar(analisis, decision)

    # ======================================
    # ESTADISTICAS
    # ======================================

    def mostrar_estadisticas(self):

        print("\n========== ESTADISTICAS NETSHIELD ==========")

        print(
            "Alertas procesadas:",
            self.alertas_procesadas
        )

        print("\nAmenazas detectadas:")

        for tipo, cantidad in self.amenazas_detectadas.items():
            print(f"{tipo}: {cantidad}")

        print("\nClasificaciones de persistencia:")

        for estado, cantidad in self.clasificaciones_persistencia.items():
            print(f"{estado}: {cantidad}")

        print("\nNiveles de riesgo correlacionado:")

        for nivel, cantidad in self.niveles_riesgo.items():
            print(f"{nivel}: {cantidad}")

        print("============================================\n")
