"""
Configuracion compartida de pytest para NetShield.

- Asegura que la raiz del proyecto este en sys.path para que los
  modulos (detection, agent, prevention, storage) se importen bien
  sin importar desde donde se ejecute pytest.
- Omite automaticamente las pruebas marcadas con @pytest.mark.scapy
  cuando la libreria scapy no esta instalada, para que la suite no
  falle en entornos sin captura de paquetes.
"""

import sys

from pathlib import Path

import pytest


# Raiz del proyecto (donde esta este conftest.py).
RAIZ = Path(__file__).resolve().parent

if str(RAIZ) not in sys.path:
    sys.path.insert(0, str(RAIZ))


# Deteccion de disponibilidad de scapy.
try:
    import scapy  # noqa: F401
    SCAPY_DISPONIBLE = True
except ImportError:
    SCAPY_DISPONIBLE = False


def pytest_collection_modifyitems(config, items):
    """Omite las pruebas marcadas con 'scapy' si la libreria falta."""

    if SCAPY_DISPONIBLE:
        return

    razon = pytest.mark.skip(
        reason="scapy no esta instalado; prueba omitida"
    )

    for item in items:
        if "scapy" in item.keywords:
            item.add_marker(razon)


# ==========================================
# SCRIPTS-DEMO HEREDADOS (NO SON PRUEBAS PYTEST)
# ==========================================
# Los siguientes archivos test_*.py son scripts de demostracion
# escritos con print() en el nivel superior del modulo (no definen
# funciones test_ con asserts). pytest no debe recolectarlos: se
# ejecutan a mano con "python test/<archivo>.py". Se listan aqui para
# que la suite automatizada (pytest) solo incluya pruebas reales.

_SCRIPTS_DEMO = [
    "test_agent.py",
    "test_agent_correlation.py",
    "test_agent_ml.py",
    "test_agent_persistence.py",
    "test_arp.py",
    "test_baseline_analysis.py",
    "test_brute_force.py",
    "test_correlation.py",
    "test_ml_features.py",
    "test_ml_live.py",
    "test_ml_predictor.py",
    "test_port_scan.py",
    "test_threat_correlation.py",
    "test_traffic_persistence.py",
]

# Rutas absolutas para que pytest las ignore de forma fiable en
# cualquier sistema operativo (Windows incluido).
collect_ignore = [
    str(RAIZ / "test" / nombre) for nombre in _SCRIPTS_DEMO
]

# Patron glob como red de seguridad adicional.
collect_ignore_glob = [
    str(RAIZ / "test" / nombre) for nombre in _SCRIPTS_DEMO
]
