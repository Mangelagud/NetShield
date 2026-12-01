# Pruebas de NetShield

## Suite automatizada (pytest)

Pruebas con aserciones que se ejecutan y verifican solas. Desde la raíz del proyecto:

```bash
pip install pytest
python -m pytest
```

Suites incluidas:

| Archivo | Qué verifica |
|---------|--------------|
| `test_firewall_ips.py` | Prevención activa (IPS): modo simulación por defecto, lista blanca, niveles de bloqueo e integración agente + firewall. |
| `test_deteccion_ajustada.py` | Ajustes de detección: el umbral de correlación descarta el ruido y deja pasar las amenazas reales. |
| `test_database_consultas.py` | Consultas del dashboard (búsqueda con filtros, IPs más activas, estadísticas, detalle) sobre una BD temporal. |

Ninguna de estas pruebas realiza bloqueos reales ni requiere scapy, así que son seguras de ejecutar en cualquier entorno.

## Scripts de demostración (ejecución manual)

El resto de archivos `test_*.py` de esta carpeta son scripts de demostración antiguos (usan `print`, no asserts). pytest los ignora automáticamente. Se ejecutan a mano, por ejemplo:

```bash
python test/test_correlation.py
```

Algunos requieren **scapy** instalado (`test_arp.py`, `test_brute_force.py`, `test_ml_features.py`, `test_ml_live.py`, `test_port_scan.py`).

## Pruebas que requieren scapy

Las pruebas marcadas con `@pytest.mark.scapy` se omiten automáticamente si scapy no está instalado, para que la suite no falle en entornos sin captura de paquetes.
