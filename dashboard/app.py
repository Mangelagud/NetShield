"""
NetShield - Panel de administracion (Dashboard)

Servidor web ligero basado en Flask que visualiza las alertas y
estadisticas almacenadas por NetShield en la base de datos SQLite.

Reutiliza las funciones de consulta definidas en storage/database.py
sin modificar el nucleo de deteccion.

Ejecucion:
    python dashboard/app.py

Luego abre en el navegador: http://127.0.0.1:5000
"""

import sys

from pathlib import Path

from flask import Flask, jsonify, render_template


# ==========================================
# CONFIGURACION DE RUTAS
# ==========================================
# Agregamos la raiz del proyecto al path para poder importar
# el modulo storage.database sin importar desde donde se ejecute.

RAIZ_PROYECTO = Path(__file__).resolve().parent.parent

if str(RAIZ_PROYECTO) not in sys.path:
    sys.path.insert(0, str(RAIZ_PROYECTO))

from storage.database import (  # noqa: E402
    inicializar_bd,
    contar_alertas,
    consultar_ultimas_alertas,
    estadisticas_por_riesgo,
    estadisticas_por_tipo,
)


# ==========================================
# APLICACION FLASK
# ==========================================

app = Flask(__name__)


# ==========================================
# PAGINA PRINCIPAL
# ==========================================

@app.route("/")
def index():
    return render_template("index.html")


# ==========================================
# API: RESUMEN DE ESTADISTICAS
# ==========================================

@app.route("/api/resumen")
def api_resumen():
    """Devuelve totales y conteos agrupados para las tarjetas."""

    por_riesgo = estadisticas_por_riesgo()

    # Diccionario normalizado para acceso rapido desde el frontend.
    conteo_riesgo = {
        fila["nivel_riesgo"]: fila["cantidad"]
        for fila in por_riesgo
    }

    return jsonify({
        "total_alertas": contar_alertas(),
        "por_riesgo": por_riesgo,
        "conteo_riesgo": conteo_riesgo,
        "por_tipo": estadisticas_por_tipo(),
    })


# ==========================================
# API: ULTIMAS ALERTAS
# ==========================================

@app.route("/api/alertas")
def api_alertas():
    """Devuelve las ultimas alertas registradas."""

    return jsonify(consultar_ultimas_alertas(limite=50))


# ==========================================
# EJECUCION DIRECTA
# ==========================================

if __name__ == "__main__":

    # Garantizamos que la tabla exista antes de servir datos.
    inicializar_bd()

    print("\n========== NETSHIELD DASHBOARD ==========")
    print("Panel disponible en: http://127.0.0.1:5000")
    print("Presiona CTRL+C para detener.")
    print("=========================================\n")

    app.run(host="127.0.0.1", port=5000, debug=True)
