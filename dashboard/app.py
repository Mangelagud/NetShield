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

from flask import Flask, jsonify, render_template, request, abort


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
    ips_mas_activas,
    consultar_alerta_por_id,
    buscar_alertas,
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
# API: ULTIMAS ALERTAS (CON FILTROS)
# ==========================================

@app.route("/api/alertas")
def api_alertas():
    """
    Devuelve las ultimas alertas registradas.

    Parametros de consulta opcionales:
        - limite: numero maximo de alertas (por defecto 50, maximo 500)
        - ip: filtra por IP de origen o destino (coincidencia parcial)
        - riesgo: filtra por nivel de riesgo (coincidencia parcial)
    """

    # Limite acotado para evitar consultas excesivas.
    try:
        limite = int(request.args.get("limite", 50))
    except (TypeError, ValueError):
        limite = 50

    limite = max(1, min(limite, 500))

    ip = (request.args.get("ip") or "").strip()
    riesgo = (request.args.get("riesgo") or "").strip()

    # Cuando no hay filtros usamos la consulta existente (mas rapida).
    # Con filtros usamos la consulta filtrada que recorre toda la BD,
    # no solo las ultimas alertas, para no "perder" registros antiguos.
    if not ip and not riesgo:
        return jsonify(consultar_ultimas_alertas(limite=limite))

    return jsonify(buscar_alertas(ip=ip, riesgo=riesgo, limite=limite))


# ==========================================
# API: IPS MAS ACTIVAS
# ==========================================

@app.route("/api/ips-activas")
def api_ips_activas():
    """Devuelve las IP de origen con mas alertas registradas."""

    return jsonify(ips_mas_activas(limite=10))


# ==========================================
# API: DETALLE DE UNA ALERTA
# ==========================================

@app.route("/api/alerta/<int:id_alerta>")
def api_alerta_detalle(id_alerta):
    """Devuelve el detalle completo de una alerta por su ID."""

    alerta = consultar_alerta_por_id(id_alerta)

    if alerta is None:
        abort(404, description="Alerta no encontrada")

    return jsonify(alerta)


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
