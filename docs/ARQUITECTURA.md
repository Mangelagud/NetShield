# Arquitectura — NetShield

Este documento describe la arquitectura de NetShield: cómo fluyen los datos entre los módulos y qué hace cada componente.

---

## 1. Visión general

NetShield es un sistema por capas. El tráfico entra por la capa de monitoreo, pasa por los detectores, se correlaciona en una puntuación de riesgo, el agente decide la respuesta, el IPS puede bloquear y todo se persiste para visualizarse en el dashboard.

```mermaid
flowchart TD
    RED[Red local / Paquetes] --> MON[Monitoreo<br/>packet_monitor]

    MON --> DET[Detectores]
    MON --> ML[Machine Learning<br/>Isolation Forest]

    DET --> COR[Motor de correlación<br/>threat_correlation]
    ML --> COR

    COR --> AG[Agente inteligente<br/>agent]
    AG --> IPS[Prevención activa<br/>firewall]
    AG --> BD[(Base de datos<br/>SQLite)]

    BD --> DASH[Dashboard web<br/>Flask]
    DASH --> USER[Navegador]

    subgraph Detectores
        DET1[Escaneo de puertos]
        DET2[Tráfico anormal]
        DET3[Fuerza bruta]
        DET4[Persistencia]
    end
    DET --- DET1 & DET2 & DET3 & DET4
```

---

## 2. Componentes

### 2.1 Monitoreo (`monitoring/`)
- **`packet_monitor.py`**: captura paquetes con Scapy, los pasa a cada detector y coordina el flujo hacia la correlación y el agente. Inicializa los detectores y el IPS.
- **`network_scanner.py`**: descubre dispositivos de la red local y obtiene la IP/segmento local.

### 2.2 Detección (`detection/`)
- **`port_scan_detector.py`**: detecta escaneos (TCP SYN a muchos puertos).
- **`traffic_anomaly_detector.py`**: detecta flujos con velocidad de paquetes anómala.
- **`brute_force_detector.py`**: detecta conexiones repetitivas a un mismo servicio.
- **`traffic_persistence_detector.py`**: clasifica la persistencia de una anomalía.
- **`ml_anomaly_detector.py` / `ml_predictor.py`**: extracción de características y predicción con Isolation Forest.
- **`threat_correlation.py`**: combina las señales de todos los detectores, calcula una puntuación y asigna un nivel de riesgo.

### 2.3 Agente (`agent/`)
- **`agent.py`**: ciclo **percibir → analizar → decidir → actuar**. Determina la gravedad, decide la respuesta y, si hay un IPS configurado y el nivel lo autoriza, solicita el bloqueo. Construye el registro que se guarda en la BD.

### 2.4 Prevención (`prevention/`)
- **`firewall.py`**: ejecuta el bloqueo real de IPs con `netsh advfirewall` (Windows). Incluye modo simulación, lista blanca y control por nivel de riesgo.

### 2.5 Almacenamiento (`storage/`)
- **`database.py`**: inicializa la BD SQLite, guarda alertas y ofrece consultas (últimas alertas, estadísticas por riesgo/tipo, búsqueda con filtros, IPs más activas, detalle por ID).

### 2.6 Dashboard (`dashboard/`)
- **`app.py`**: servidor Flask con endpoints JSON (`/api/resumen`, `/api/alertas`, `/api/ips-activas`, `/api/alerta/<id>`).
- **`templates/index.html`**: interfaz web con gráficos (Chart.js), filtros, detalle e IPs activas.

---

## 3. Ciclo del agente

```mermaid
flowchart LR
    P[Percibir<br/>recibe alerta] --> A[Analizar<br/>calcula gravedad]
    A --> D[Decidir<br/>elige respuesta]
    D --> AC[Actuar<br/>registra y/o bloquea]
    AC --> BD[(SQLite)]
    AC --> FW[Firewall / IPS]
```

| Gravedad | Decisión |
|----------|----------|
| BAJA | REGISTRAR_EVENTO |
| MEDIA | GENERAR_ALERTA |
| ALTA | ALERTA_PRIORITARIA |
| CRÍTICA | ALERTA_CRÍTICA (+ bloqueo si el IPS está activo) |

---

## 4. Modelo de datos (tabla `alertas`)

| Columna | Descripción |
|---------|-------------|
| `id` | Identificador autoincremental |
| `fecha_hora` | Momento de la alerta |
| `tipo` | Tipo de amenaza (p. ej. `CORRELACION_AMENAZA`) |
| `ip_origen` / `ip_destino` | Direcciones involucradas |
| `nivel_riesgo` | BAJO / MEDIO / ALTO / CRÍTICO |
| `puntuacion` | Puntuación de riesgo calculada |
| `senales` | Señales detectadas (JSON) |
| `accion` | Respuesta del agente (incluye resultado del IPS) |
| `detalles` | Volcado completo del resultado (JSON) |
| `estado_persistencia` | Estado de persistencia, si aplica |
| `alertas_repetidas` | Repeticiones observadas |
| `duracion_segundos` | Duración de la anomalía |

---

## 5. Decisiones de diseño

- **Seguridad primero en el IPS**: el bloqueo real está desactivado por defecto y protegido por lista blanca, para no comprometer la conectividad del equipo.
- **Correlación por puntos**: en lugar de alertar por cada señal, se acumulan puntos por tipo de señal y se asigna un nivel de riesgo único, lo que reduce ruido y da contexto.
- **Umbral anti-ruido**: las correlaciones de puntuación muy baja se descartan, evitando llenar la base de datos de falsos positivos.
- **Separación lectura/escritura**: el dashboard solo lee la BD; el monitoreo escribe. Permite ejecutarlos de forma independiente.
