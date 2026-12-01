"""
Pruebas de la prevencion activa (IPS) - prevention/firewall.py

Verifican las capas de seguridad del firewall y su integracion con el
agente. Ninguna de estas pruebas realiza un bloqueo real: cuando el IPS
esta "activo" fuera de Windows, el modulo degrada a simulacion, por lo
que son seguras de ejecutar en cualquier entorno.
"""

from agent.agent import AgenteNetShield
from prevention.firewall import Firewall


# ======================================
# MODO SIMULACION POR DEFECTO
# ======================================

def test_simulacion_por_defecto():
    """Sin activar, el IPS nunca bloquea de verdad."""
    fw = Firewall()
    resultado = fw.bloquear_ip("8.8.8.8")
    assert resultado["estado"] == "SIMULADA"
    assert "8.8.8.8" not in fw.listar_bloqueos()


def test_estado_inicial_inactivo():
    estado = Firewall().estado()
    assert estado["activo"] is False
    assert estado["soporta_bloqueo_real"] is False
    assert estado["ips_bloqueadas"] == []


# ======================================
# LISTA BLANCA
# ======================================

def test_whitelist_protege_loopback_y_especiales():
    """Loopback, multicast, link-local, etc. nunca se bloquean."""
    fw = Firewall(activo=True)
    for ip in ["127.0.0.1", "0.0.0.0", "224.0.0.1", "169.254.1.1"]:
        assert fw.bloquear_ip(ip)["estado"] == "PROTEGIDA"


def test_whitelist_protege_gateway_agregado():
    """Una IP agregada a la whitelist (p. ej. gateway) no se bloquea."""
    fw = Firewall(activo=True)
    fw.agregar_a_whitelist("192.168.1.1")
    assert fw.bloquear_ip("192.168.1.1")["estado"] == "PROTEGIDA"


def test_ip_invalida_tratada_como_protegida():
    """Una entrada que no es IP valida nunca se bloquea (seguro)."""
    fw = Firewall(activo=True)
    assert fw.bloquear_ip("no-es-ip")["estado"] == "PROTEGIDA"


def test_en_whitelist_directo():
    fw = Firewall()
    assert fw.en_whitelist("127.0.0.1") is True
    assert fw.en_whitelist("224.0.0.1") is True   # multicast
    assert fw.en_whitelist("8.8.8.8") is False    # publica, enrutable


# ======================================
# NIVELES DE RIESGO
# ======================================

def test_debe_bloquear_solo_critico_por_defecto():
    fw = Firewall()
    assert fw.debe_bloquear("CRITICO") is True
    assert fw.debe_bloquear("ALTO") is False
    assert fw.debe_bloquear("MEDIO") is False
    assert fw.debe_bloquear("BAJO") is False
    assert fw.debe_bloquear(None) is False


def test_niveles_bloqueo_configurables():
    fw = Firewall(niveles_bloqueo={"CRITICO", "ALTO"})
    assert fw.debe_bloquear("ALTO") is True
    assert fw.debe_bloquear("MEDIO") is False


def test_debe_bloquear_no_distingue_mayusculas():
    fw = Firewall()
    assert fw.debe_bloquear("critico") is True


# ======================================
# INTEGRACION AGENTE + FIREWALL
# ======================================

def _alerta(nivel, ip):
    return {
        "tipo": "CORRELACION_AMENAZA",
        "ip_origen": ip,
        "ip_destino": "192.168.1.10",
        "nivel_riesgo": nivel,
        "puntuacion_riesgo": 70 if nivel == "CRITICO" else 45,
        "senales_detectadas": ["TRAFICO_ANORMAL"],
    }


def test_agente_no_bloquea_niveles_bajos():
    """BAJO y ALTO no deben disparar el IPS (solo CRITICO)."""
    fw = Firewall(activo=True, niveles_bloqueo={"CRITICO"})
    agente = AgenteNetShield(firewall=fw)

    for nivel in ["BAJO", "MEDIO", "ALTO"]:
        res = agente.procesar_alerta(_alerta(nivel, "203.0.113.5"))
        assert res["accion"] == "SIMULACION - Sin bloqueo real"


def test_agente_solicita_bloqueo_en_critico():
    """
    CRITICO solicita el bloqueo de la IP correcta.

    Se usa el IPS en modo simulacion (activo=False) para que el
    resultado sea determinista y no dependa del sistema operativo ni
    de permisos de administrador (en Windows sin admin, netsh falla;
    en Linux no existe). Lo relevante es que el agente SOLICITA el
    bloqueo de la IP de origen cuando el nivel es CRITICO.
    """
    fw = Firewall(activo=False, niveles_bloqueo={"CRITICO"})
    agente = AgenteNetShield(firewall=fw)

    res = agente.procesar_alerta(_alerta("CRITICO", "203.0.113.7"))

    # En modo simulacion la accion nombra la IP que se bloquearia.
    assert "203.0.113.7" in res["accion"]
    assert res["accion"] != "SIMULACION - Sin bloqueo real"


def test_agente_no_bloquea_ip_protegida_aunque_sea_critico():
    """Una IP en whitelist nunca se bloquea, ni en CRITICO."""
    fw = Firewall(activo=True, niveles_bloqueo={"CRITICO"})
    fw.agregar_a_whitelist("192.168.1.1")
    agente = AgenteNetShield(firewall=fw)

    res = agente.procesar_alerta(_alerta("CRITICO", "192.168.1.1"))
    assert "lista blanca" in res["accion"].lower()


def test_agente_sin_firewall_siempre_simula():
    """Sin firewall configurado, el agente nunca bloquea."""
    agente = AgenteNetShield()
    res = agente.procesar_alerta(_alerta("CRITICO", "203.0.113.9"))
    assert res["accion"] == "SIMULACION - Sin bloqueo real"
