"""
Pruebas de las funciones de consulta de storage/database.py usadas por
el dashboard (busqueda con filtros, IPs mas activas, estadisticas y
detalle por ID).

Usan una base de datos SQLite temporal (no tocan la BD real del
proyecto) redirigiendo ARCHIVO_BD con monkeypatch.
"""

import importlib

import pytest


@pytest.fixture
def bd(tmp_path, monkeypatch):
    """
    Prepara un modulo database apuntando a una BD temporal con datos
    de ejemplo, y lo devuelve listo para consultar.
    """

    from storage import database

    # Redirigir la ruta de la BD a un archivo temporal.
    archivo = tmp_path / "test_netshield.db"
    monkeypatch.setattr(database, "ARCHIVO_BD", archivo)

    database.inicializar_bd()

    # Insertar alertas de ejemplo con distintos niveles e IPs.
    muestras = [
        {"nivel_riesgo": "CRITICO", "ip_origen": "203.0.113.5",
         "ip_destino": "192.168.1.10", "tipo": "CORRELACION_AMENAZA",
         "puntuacion_riesgo": 80, "senales_detectadas": ["TRAFICO_ANORMAL"]},
        {"nivel_riesgo": "ALTO", "ip_origen": "203.0.113.5",
         "ip_destino": "192.168.1.10", "tipo": "CORRELACION_AMENAZA",
         "puntuacion_riesgo": 45, "senales_detectadas": ["TRAFICO_ANORMAL"]},
        {"nivel_riesgo": "BAJO", "ip_origen": "192.168.1.60",
         "ip_destino": "192.168.1.10", "tipo": "CORRELACION_AMENAZA",
         "puntuacion_riesgo": 15, "senales_detectadas": ["TRAFICO_ANORMAL"]},
        {"nivel_riesgo": "MEDIO", "ip_origen": "198.51.100.7",
         "ip_destino": "192.168.1.10", "tipo": "CORRELACION_AMENAZA",
         "puntuacion_riesgo": 25, "senales_detectadas": ["ANOMALIA_ML"]},
    ]

    for m in muestras:
        database.guardar_alerta(m)

    return database


# ======================================
# CONTEO Y ESTADISTICAS
# ======================================

def test_contar_alertas(bd):
    assert bd.contar_alertas() == 4


def test_estadisticas_por_riesgo(bd):
    stats = {f["nivel_riesgo"]: f["cantidad"]
             for f in bd.estadisticas_por_riesgo()}
    assert stats["CRITICO"] == 1
    assert stats["ALTO"] == 1
    assert stats["BAJO"] == 1
    assert stats["MEDIO"] == 1


def test_estadisticas_por_tipo(bd):
    stats = {f["tipo"]: f["cantidad"]
             for f in bd.estadisticas_por_tipo()}
    assert stats["CORRELACION_AMENAZA"] == 4


# ======================================
# BUSQUEDA CON FILTROS
# ======================================

def test_buscar_por_riesgo_critico(bd):
    res = bd.buscar_alertas(riesgo="critico", limite=100)
    assert len(res) == 1
    assert res[0]["nivel_riesgo"] == "CRITICO"


def test_buscar_por_ip(bd):
    """La IP 203.0.113.5 aparece en 2 alertas."""
    res = bd.buscar_alertas(ip="203.0.113.5", limite=100)
    assert len(res) == 2


def test_buscar_combinado_ip_y_riesgo(bd):
    res = bd.buscar_alertas(ip="203.0.113.5", riesgo="alto", limite=100)
    assert len(res) == 1
    assert res[0]["nivel_riesgo"] == "ALTO"


def test_buscar_sin_coincidencias(bd):
    assert bd.buscar_alertas(ip="10.0.0.99", limite=100) == []


def test_buscar_respeta_limite(bd):
    assert len(bd.buscar_alertas(limite=2)) == 2


# ======================================
# IPS MAS ACTIVAS
# ======================================

def test_ips_mas_activas_ordena_por_cantidad(bd):
    ips = bd.ips_mas_activas(limite=10)
    assert ips[0]["ip_origen"] == "203.0.113.5"
    assert ips[0]["cantidad"] == 2


def test_ips_mas_activas_riesgo_por_severidad(bd):
    """La IP 203.0.113.5 tiene una CRITICA y una ALTA -> riesgo max CRITICO."""
    ips = {x["ip_origen"]: x for x in bd.ips_mas_activas(limite=10)}
    assert ips["203.0.113.5"]["riesgo_max"] == "CRITICO"


# ======================================
# DETALLE POR ID
# ======================================

def test_consultar_alerta_por_id(bd):
    alertas = bd.consultar_ultimas_alertas(limite=1)
    id_alerta = alertas[0]["id"]
    detalle = bd.consultar_alerta_por_id(id_alerta)
    assert detalle is not None
    assert detalle["id"] == id_alerta


def test_consultar_alerta_inexistente(bd):
    assert bd.consultar_alerta_por_id(999999) is None
