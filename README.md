# NetShield 🛡️

**Sistema inteligente de detección y prevención de intrusiones (IDS/IPS)** para redes locales (LAN), desarrollado en Python. NetShield monitorea el tráfico de red, identifica comportamientos sospechosos, detecta amenazas y evalúa riesgos combinando detección tradicional con técnicas de aprendizaje automático.

## 📖 Descripción

NetShield captura y analiza el tráfico de red en tiempo real mediante **Scapy**, aplica distintos detectores para identificar actividades sospechosas, utiliza un modelo de **Machine Learning (Isolation Forest)** para reconocer anomalías y cuenta con un **agente inteligente** que analiza las alertas y decide las acciones a tomar. Todos los eventos se almacenan en **SQLite** para conservar un historial de amenazas.

## · Características

- 🔍 **Captura y análisis de paquetes** en tiempo real con Scapy
- 🚪 **Detector de escaneo de puertos** (conexiones TCP SYN a múltiples puertos)
- 📈 **Detector de tráfico anormal** (flujos por encima del umbral de velocidad)
- 🔑 **Detector de posible fuerza bruta** (conexiones TCP repetitivas a un mismo servicio)
- 🤖 **Machine Learning** con Isolation Forest para detección de anomalías
- ⏱️ **Detector de persistencia** que clasifica eventos por repetición y duración
- 🔗 **Motor de correlación** que relaciona señales y calcula niveles de riesgo
- 🧠 **Agente inteligente** que percibe, analiza, decide y ejecuta respuestas
- 💾 **Almacenamiento en SQLite** de alertas, riesgos, señales y persistencia

## 🗂️ Estructura del proyecto

NetShield/ ├── agent/ # Agente inteligente (percepción, análisis y decisión) ├── detection/ # Detectores de amenazas y anomalías ├── monitoring/ # Captura y monitoreo de tráfico ├── storage/ # Persistencia y base de datos SQLite ├── test/ # Pruebas ├── main.py # Punto de entrada └── requirements.txt


## ▪ Requisitos

- Python 3.x
- [Npcap](https://npcap.com/) (para la captura de paquetes en Windows)
- Dependencias listadas en `requirements.txt` (Scapy, scikit-learn, etc.)

> ⚠️ La captura de tráfico suele requerir **permisos de administrador**.

## ⚙️ Instalación

1. Clona el repositorio:
   ```bash
   git clone https://github.com/Mangelagud/NetShield.git
   cd NetShield
Crea y activa un entorno virtual:

python -m venv venv
venv\Scripts\activate       # En Windows
source venv/bin/activate    # En Linux/Mac
Instala las dependencias:

pip install -r requirements.txt
→ Uso
python main.py
🧪 Pruebas
python -m pytest
▪ Estado del proyecto
Módulo	Estado	Descripción
Núcleo de detección	✓ Implementado	Captura, monitoreo y detectores tradicionales
Inteligencia y análisis	✓ Implementado	Isolation Forest, persistencia, correlación y agente
Almacenamiento	✓ Implementado	Registro y consulta de eventos con SQLite
Interfaz gráfica (Dashboard)	⏳ Pendiente	Panel de administración y visualización
Prevención activa (IPS)	⏳ Pendiente	Bloqueo real de conexiones y respuesta automática
✓ Funcionalidades completadas
Configuración del entorno (Python, Scapy, Npcap)
Reconocimiento de red (interfaces, IPs, segmento LAN)
Captura de paquetes en tiempo real
Detectores de escaneo de puertos, tráfico anormal y fuerza bruta
Modelo Isolation Forest entrenado con 360 registros de tráfico LAN
Detector de persistencia y motor de correlación de riesgo
Agente inteligente con respuestas simuladas
Base de datos SQLite y pruebas de integración entre módulos
⏳ Funcionalidades pendientes
Panel de administración (Dashboard): visualización de dispositivos, tráfico, alertas, riesgos e historial
Prevención activa (IPS): bloqueo efectivo de IPs/conexiones peligrosas con control de falsos positivos
Optimización de detectores: ajuste de umbrales para reducir falsos positivos
Mejora de detección de fuerza bruta: integrar registros de autenticación
Mejoras de visualización: consulta más accesible de alertas, estadísticas y decisiones
Pruebas finales de seguridad: escenarios de ataque controlados
Documentación y presentación final: documentación técnica, diagramas y manual
🗺️ Roadmap
Panel de administración — visualizar y demostrar lo ya construido
Mejoras de detección — reducir falsos positivos
Prevención activa — bloqueos controlados (IPS)
Pruebas finales — evaluación completa del IDS/IPS
Documentación final — resultados y presentación del proyecto
📌 Estado general
NetShield cuenta con un núcleo IDS funcional: captura, monitoreo, detección, aprendizaje automático, correlación, toma de decisiones y almacenamiento ya están implementados y probados. El siguiente gran paso es dotarlo de una interfaz de administración y de capacidades de prevención activa para evolucionar hacia una solución IDS/IPS completa.

📄 Licencia
Este proyecto está bajo la licencia MIT.