# NetShield 🛡️

**Sistema inteligente de detección y prevención de intrusiones (IDS/IPS)** para redes locales (LAN), desarrollado en Python. NetShield monitorea el tráfico de red, identifica comportamientos sospechosos, detecta amenazas, evalúa riesgos combinando detección tradicional con aprendizaje automático y, cuando se activa, **bloquea las amenazas críticas** mediante el firewall del sistema.

## 📖 Descripción

NetShield captura y analiza el tráfico de red en tiempo real con **Scapy**, aplica varios detectores para identificar actividades sospechosas, usa un modelo de **Machine Learning (Isolation Forest)** para reconocer anomalías y cuenta con un **agente inteligente** que analiza las alertas y decide la respuesta. Un **motor de correlación** combina las señales y calcula el nivel de riesgo, un módulo de **prevención activa (IPS)** puede bloquear IPs peligrosas, y un **panel web (dashboard)** permite visualizar todo en tiempo real. Los eventos se almacenan en **SQLite** para conservar el historial.

## ✨ Características

### Detección (IDS)
- 🔍 **Captura y análisis de paquetes** en tiempo real con Scapy
- 🚪 **Detector de escaneo de puertos** (conexiones TCP SYN a múltiples puertos)
- 📈 **Detector de tráfico anormal** (flujos por encima del umbral de velocidad)
- 🔑 **Detector de posible fuerza bruta** (conexiones TCP repetitivas a un mismo servicio)
- 🤖 **Machine Learning** con Isolation Forest para detección de anomalías
- ⏱️ **Detector de persistencia** que clasifica eventos por repetición y duración
- 🔗 **Motor de correlación** que relaciona señales y calcula niveles de riesgo
- 🧠 **Agente inteligente** que percibe, analiza, decide y ejecuta respuestas

### Prevención (IPS)
- 🚫 **Bloqueo real de IPs** mediante el firewall de Windows (`netsh advfirewall`)
- 🔒 **Seguro por defecto**: arranca en modo simulación; el bloqueo real se activa de forma explícita
- 🛡️ **Lista blanca** que protege el gateway, la IP propia, loopback y direcciones reservadas

### Visualización y almacenamiento
- 📊 **Dashboard web** (Flask) con gráficos, filtros, detalle de alertas e IPs más activas
- 💾 **Almacenamiento en SQLite** de alertas, riesgos, señales y persistencia

### Calidad
- ✅ **Suite de pruebas automatizadas** con pytest (30 pruebas)

## 🗂️ Estructura del proyecto

```
NetShield/
├── agent/              # Agente inteligente (percepción, análisis, decisión, acción)
├── detection/          # Detectores de amenazas, ML y motor de correlación
├── monitoring/         # Captura y monitoreo de tráfico, escaneo de red
├── prevention/         # Prevención activa (IPS): firewall
├── storage/            # Persistencia y base de datos SQLite
├── dashboard/          # Panel web (Flask) + plantilla HTML
├── test/               # Pruebas (pytest) y scripts de demostración
├── docs/               # Documentación: manual y arquitectura
├── conftest.py         # Configuración de pytest
├── pytest.ini          # Configuración de pytest
├── main.py             # Punto de entrada (menú principal)
└── requirements.txt
```

## 📋 Requisitos

- Python 3.x
- [Npcap](https://npcap.com/) (para la captura de paquetes en Windows)
- Dependencias en `requirements.txt` (Scapy, psutil, Flask, scikit-learn, etc.)

> ⚠️ La captura de tráfico y el bloqueo real de IPs requieren **permisos de administrador**.

## ⚙️ Instalación

1. Clona el repositorio:
   ```bash
   git clone https://github.com/Mangelagud/NetShield.git
   cd NetShield
   ```

2. Crea y activa un entorno virtual:
   ```bash
   python -m venv venv
   venv\Scripts\activate       # En Windows
   source venv/bin/activate    # En Linux/Mac
   ```

3. Instala las dependencias:
   ```bash
   pip install -r requirements.txt
   ```

## 🚀 Uso

### Monitoreo (IDS)

```bash
python main.py
```

Menú principal:
1. **Descubrir dispositivos** — escanea la red local
2. **Monitorear tráfico** — inicia la captura y detección en tiempo real
3. **Prevención activa (IPS)** — gestiona el bloqueo de IPs (ver abajo)
4. **Salir**

### Dashboard web

En una terminal aparte, con el monitoreo corriendo:

```bash
python dashboard/app.py
```

Abre **http://127.0.0.1:5000** en el navegador. El panel muestra estadísticas, gráficos, las últimas alertas (con filtros por IP y riesgo), el detalle de cada alerta y las IPs más activas. Se actualiza solo cada 5 segundos.

> El dashboard **lee** la base de datos; el monitoreo (`main.py`) es quien **captura y guarda** las alertas. Para ver datos en tiempo real, mantén ambos corriendo.

### Prevención activa (IPS)

Por seguridad, el IPS arranca **desactivado** (solo simula). Para activar el bloqueo real:

1. Ejecuta NetShield **como administrador**.
2. Menú principal → opción **3 (Prevención activa)** → **Activar bloqueo real**.
3. A partir de ahí, las amenazas de nivel **CRÍTICO** se bloquean en el firewall.

El submenú también permite listar, bloquear y desbloquear IPs manualmente.

## 🧪 Pruebas

```bash
pip install pytest
python -m pytest
```

Deberías ver `30 passed`. Las pruebas no realizan bloqueos reales ni requieren scapy. Más detalles en [`test/README.md`](test/README.md).

## 📊 Estado del proyecto

| Módulo | Estado | Descripción |
|--------|--------|-------------|
| Núcleo de detección | ✅ | Captura, monitoreo y detectores tradicionales |
| Inteligencia y análisis | ✅ | Isolation Forest, persistencia, correlación y agente |
| Almacenamiento | ✅ | Registro y consulta de eventos con SQLite |
| Dashboard | ✅ | Panel web con gráficos, filtros y detalle |
| Ajuste de detección | ✅ | Umbrales afinados para reducir falsos positivos |
| Prevención activa (IPS) | ✅ | Bloqueo real de IPs con salvaguardas de seguridad |
| Pruebas | ✅ | Suite automatizada con pytest (30 pruebas) |

NetShield es un **IDS/IPS funcional y completo**: detecta, analiza, correlaciona, decide, previene, almacena y visualiza.

## 📚 Documentación

- [Manual de uso](docs/MANUAL.md) — guía detallada paso a paso y referencia de configuración
- [Arquitectura](docs/ARQUITECTURA.md) — diagrama del flujo de datos y descripción de módulos

## 📄 Licencia

Este proyecto está bajo la licencia MIT.
