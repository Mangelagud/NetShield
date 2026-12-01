"""
Pruebas de los ajustes de deteccion para reducir falsos positivos.

Verifican el nuevo umbral puntuacion_minima del motor de correlacion:
las senales aisladas de bajo peso (ruido) se descartan, mientras que
las amenazas reales siguen generando alertas.
"""

from detection.threat_correlation import MotorCorrelacionAmenazas


# ======================================
# FILTRO DE RUIDO (puntuacion_minima)
# ======================================

def test_ruido_de_bajo_peso_se_descarta():
    """
    Una sola senal de trafico de baja velocidad (10 puntos) queda por
    debajo del umbral minimo (15) y no debe generar correlacion.
    """
    motor = MotorCorrelacionAmenazas(puntuacion_minima=15)

    alerta = {
        "tipo": "TRAFICO_ANORMAL",
        "ip_origen": "192.168.1.50",
        "ip_destino": "192.168.1.10",
        "paquetes_por_segundo": 120,   # < 300 -> solo 10 puntos
    }

    resultado = motor.analizar(alerta, ahora=1)
    assert resultado is None


def test_trafico_significativo_si_genera_alerta():
    """Trafico de alta velocidad (>=300 pps) supera el umbral."""
    motor = MotorCorrelacionAmenazas(puntuacion_minima=15)

    alerta = {
        "tipo": "TRAFICO_ANORMAL",
        "ip_origen": "192.168.1.50",
        "ip_destino": "192.168.1.10",
        "paquetes_por_segundo": 800,   # 30 puntos
    }

    resultado = motor.analizar(alerta, ahora=1)
    assert resultado is not None
    assert resultado["puntuacion_riesgo"] >= 15
    assert resultado["nivel_riesgo"] in {"MEDIO", "ALTO", "CRITICO"}


def test_trafico_mas_persistencia_escala_a_alto():
    """Trafico anormal + persistencia debe correlacionar como amenaza."""
    motor = MotorCorrelacionAmenazas(puntuacion_minima=15)

    motor.analizar({
        "tipo": "TRAFICO_ANORMAL",
        "ip_origen": "192.168.1.50",
        "ip_destino": "192.168.1.10",
        "paquetes_por_segundo": 800,
    }, ahora=1)

    resultado = motor.analizar({
        "tipo": "CLASIFICACION_PERSISTENCIA",
        "ip_origen": "192.168.1.50",
        "ip_destino": "192.168.1.10",
        "estado": "ANOMALIA_PERSISTENTE",
    }, ahora=2)

    assert resultado is not None
    assert "TRAFICO_ANORMAL" in resultado["senales_detectadas"]
    assert "CLASIFICACION_PERSISTENCIA" in resultado["senales_detectadas"]
    assert resultado["nivel_riesgo"] in {"ALTO", "CRITICO"}


def test_fuerza_bruta_supera_umbral():
    """La fuerza bruta (30 puntos) siempre genera alerta."""
    motor = MotorCorrelacionAmenazas(puntuacion_minima=15)

    resultado = motor.analizar({
        "tipo": "POSIBLE_FUERZA_BRUTA",
        "ip_origen": "203.0.113.4",
        "ip_destino": "192.168.1.10",
    }, ahora=1)

    assert resultado is not None
    assert resultado["puntuacion_riesgo"] >= 15


def test_umbral_configurable():
    """Con umbral 0, incluso el ruido de 10 puntos pasa (compatibilidad)."""
    motor = MotorCorrelacionAmenazas(puntuacion_minima=0)

    resultado = motor.analizar({
        "tipo": "TRAFICO_ANORMAL",
        "ip_origen": "192.168.1.50",
        "ip_destino": "192.168.1.10",
        "paquetes_por_segundo": 120,
    }, ahora=1)

    assert resultado is not None
