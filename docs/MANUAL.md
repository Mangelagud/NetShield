# Manual de uso — NetShield

Guía detallada para instalar, ejecutar y entender NetShield, el sistema de detección y prevención de intrusiones (IDS/IPS) para redes locales.

---

## 1. Instalación

### Requisitos previos
- **Python 3.x**
- **Npcap** (Windows) para la captura de paquetes: https://npcap.com/
- Permisos de **administrador** para capturar tráfico y bloquear IPs

### Pasos

```bash
git clone https://github.com/Mangelagud/NetShield.git
cd NetShield
python -m venv venv
venv\Scripts\activate        # Windows
pip install -r requirements.txt
```

---

## 2. Ejecución

NetShield tiene dos procesos que trabajan juntos:

| Proceso | Comando | Función |
|---------|---------|---------|
| Monitoreo | `python main.py` → opción 2 | Captura tráfico, detecta y **guarda** alertas |
| Dashboard | `python dashboard/app.py` | **Lee** y muestra las alertas en el navegador |

Para ver datos en tiempo real, ejecuta **ambos a la vez** en terminales separadas.

### 2.1 Monitoreo (IDS)

```bash
python main.py
```

Menú:
1. **Descubrir dispositivos** — lista los equipos de la red local.
2. **Monitorear tráfico** — inicia la captura y la detección. Detén con `CTRL + C`.
3. **Prevención activa (IPS)** — gestiona el bloqueo (sección 4).
4. **Salir**.

### 2.2 Dashboard web

En otra terminal (con el entorno activado):

```bash
python dashboard/app.py
```

Abre **http://127.0.0.1:5000**. El panel ofrece:
- Tarjetas con el total de alertas y conteos por nivel de riesgo.
- Gráficos de distribución por riesgo y por tipo de amenaza.
- Tabla de últimas alertas con **filtros** por IP y por nivel.
- **Detalle** completo al hacer clic en una alerta.
- Tabla de **IPs más activas**.
- Controles para pausar el auto-refresco y elegir cuántas alertas mostrar.

> Si el dashboard muestra datos pero no cambian, es normal: solo aparecen alertas nuevas cuando el monitoreo detecta algo. Mantén `main.py` capturando en paralelo.

---

## 3. Flujo de funcionamiento

```
Paquete de red
   │
   ▼
Detectores (puertos, tráfico, fuerza bruta, persistencia, ML)
   │  generan señales
   ▼
Motor de correlación  → combina señales y calcula puntuación/riesgo
   │
   ▼
Agente inteligente    → percibe, analiza, decide
   │                     y (si procede) solicita bloqueo al IPS
   ▼
Base de datos SQLite  → guarda la alerta
   │
   ▼
Dashboard web         → lee y visualiza
```

---

## 4. Prevención activa (IPS)

### 4.1 Modo seguro por defecto

El IPS arranca **desactivado**: solo simula los bloqueos. Nada se bloquea de verdad hasta que lo actives explícitamente. Esto evita dejar el equipo sin red por accidente.

### 4.2 Activar el bloqueo real

1. Cierra NetShield si está abierto.
2. Ábrelo **como administrador** (clic derecho → "Ejecutar como administrador" en la terminal).
3. `python main.py` → opción **3 (Prevención activa)** → **1 (Activar bloqueo real)** → confirmar con `s`.

A partir de ese momento, las amenazas de nivel **CRÍTICO** se bloquean creando reglas en el firewall de Windows.

### 4.3 Submenú del IPS

| Opción | Acción |
|--------|--------|
| 1 | Activar bloqueo real (requiere admin) |
| 2 | Desactivar (volver a simulación) |
| 3 | Listar IPs bloqueadas |
| 4 | Bloquear una IP manualmente |
| 5 | Desbloquear una IP |
| 6 | Volver al menú principal |

### 4.4 Salvaguardas de seguridad

- **Lista blanca**: nunca bloquea loopback, multicast, link-local, direcciones reservadas, el gateway ni la IP propia del equipo.
- **Solo CRÍTICO**: por defecto únicamente los niveles configurados (CRÍTICO) disparan un bloqueo.
- **Degradación segura**: fuera de Windows o sin permisos, el IPS simula en lugar de fallar.
- **IP inválida**: cualquier entrada que no sea una IP válida se trata como protegida.

---

## 5. Referencia de configuración (umbrales)

Los detectores son configurables por parámetros en su constructor. Valores por defecto actuales:

### Detector de escaneo de puertos
| Parámetro | Valor | Significado |
|-----------|-------|-------------|
| `limite_puertos` | 8 | Puertos distintos para disparar la alerta |
| `ventana_segundos` | 10 | Ventana temporal de observación |

### Detector de tráfico anormal
| Parámetro | Valor | Significado |
|-----------|-------|-------------|
| `limite_pps` | 300 | Paquetes por segundo que se consideran anómalos |
| `minimo_paquetes` | 20 | Mínimo de paquetes antes de evaluar |
| `ventana_segundos` | 5 | Ventana temporal |
| `tiempo_entre_alertas` | 10 | Separación mínima entre alertas de un mismo flujo |

> Los valores `limite_pps=300` y `minimo_paquetes=20` se ajustaron para **reducir falsos positivos**: con el umbral anterior (100 pps) el tráfico LAN normal (descargas, streaming) generaba ruido.

### Detector de fuerza bruta
| Parámetro | Valor | Significado |
|-----------|-------|-------------|
| `limite_intentos` | 10 | Conexiones TCP SYN al mismo servicio para alertar |
| `ventana_segundos` | 30 | Ventana temporal |
| `tiempo_entre_alertas` | 15 | Separación mínima entre alertas |

### Motor de correlación
| Parámetro | Valor | Significado |
|-----------|-------|-------------|
| `puntuacion_minima` | 15 | Correlaciones por debajo se descartan (anti-ruido) |
| `umbral_medio` | 20 | Puntuación ≥ 20 → riesgo MEDIO |
| `umbral_alto` | 40 | Puntuación ≥ 40 → riesgo ALTO |
| `umbral_critico` | 65 | Puntuación ≥ 65 → riesgo CRÍTICO |

### Puntos por señal (correlación)
| Señal | Puntos |
|-------|--------|
| Tráfico anormal (según pps) | 10 a 40 |
| Escaneo de puertos | 20 |
| Anomalía ML | 25 |
| Fuerza bruta | 30 |
| Persistencia (según estado) | 0 a 25 |

---

## 6. Pruebas

```bash
pip install pytest
python -m pytest
```

Resultado esperado: `30 passed`. Las pruebas cubren el IPS, los ajustes de detección y las consultas del dashboard, sin realizar bloqueos reales ni requerir scapy. Ver [`test/README.md`](../test/README.md).

---

## 7. Solución de problemas

| Problema | Causa / solución |
|----------|------------------|
| `ModuleNotFoundError: No module named 'flask'` | Activa el entorno virtual y ejecuta `pip install -r requirements.txt`. |
| El dashboard muestra 0 alertas | La base de datos está vacía: ejecuta el monitoreo para generar alertas. |
| El dashboard no muestra datos nuevos | Mantén `main.py` capturando tráfico en paralelo. |
| `netsh fallo ... requires elevation` | Ejecuta NetShield como administrador para bloquear IPs. |
| No se encuentra la interfaz de red | Verifica que Npcap esté instalado y que la IP local sea correcta. |
