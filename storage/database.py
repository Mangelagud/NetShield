
import sqlite3
import json

from pathlib import Path
from datetime import datetime


# ==========================================
# CONFIGURACION DE LA BASE DE DATOS
# ==========================================

DIRECTORIO = Path(__file__).resolve().parent

ARCHIVO_BD = DIRECTORIO / "netshield.db"


# ==========================================
# INICIALIZAR BASE DE DATOS
# ==========================================

def inicializar_bd():

    with sqlite3.connect(ARCHIVO_BD) as conexion:

        cursor = conexion.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS alertas (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                fecha_hora TEXT NOT NULL,

                tipo TEXT NOT NULL,

                ip_origen TEXT,

                ip_destino TEXT,

                nivel_riesgo TEXT,

                puntuacion REAL,

                senales TEXT,

                accion TEXT,

                detalles TEXT,

                estado_persistencia TEXT,

                alertas_repetidas INTEGER DEFAULT 0,

                duracion_segundos REAL DEFAULT 0
            )
        """)

        # ==================================
        # ACTUALIZAR TABLAS EXISTENTES
        # ==================================

        cursor.execute("PRAGMA table_info(alertas)")

        columnas = [
            columna[1]
            for columna in cursor.fetchall()
        ]

        nuevas_columnas = {
            "estado_persistencia": "TEXT",
            "alertas_repetidas": "INTEGER DEFAULT 0",
            "duracion_segundos": "REAL DEFAULT 0"
        }

        for nombre, tipo_columna in nuevas_columnas.items():

            if nombre not in columnas:

                cursor.execute(
                    f"ALTER TABLE alertas ADD COLUMN "
                    f"{nombre} {tipo_columna}"
                )

        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_alertas_fecha
            ON alertas(fecha_hora)
        """)

        conexion.commit()


# ==========================================
# GUARDAR ALERTA
# ==========================================

def guardar_alerta(resultado, accion=None):

    try:

        fecha_hora = resultado.get(
            "fecha",
            datetime.now().astimezone().isoformat(timespec="seconds")
        )

        tipo = resultado.get(
            "tipo",
            resultado.get("amenaza", "CORRELACION_AMENAZA")
        )

        ip_origen = resultado.get("ip_origen")
        ip_destino = resultado.get("ip_destino")

        if ip_origen == "No disponible":
            ip_origen = None

        if ip_destino == "No disponible":
            ip_destino = None

        nivel_riesgo = resultado.get("nivel_riesgo")

        puntuacion = resultado.get(
            "puntuacion_riesgo",
            resultado.get("puntuacion_ml")
        )

        senales = json.dumps(
            resultado.get("senales_detectadas", []),
            ensure_ascii=False
        )

        estado_persistencia = resultado.get(
            "estado_persistencia"
        )

        alertas_repetidas = resultado.get(
            "alertas_repetidas", 0
        )

        duracion_segundos = resultado.get(
            "duracion_segundos", 0
        )

        accion = accion or resultado.get("accion")

        detalles = json.dumps(
            resultado,
            ensure_ascii=False,
            default=str
        )

        with sqlite3.connect(ARCHIVO_BD) as conexion:

            cursor = conexion.cursor()

            cursor.execute("""
                INSERT INTO alertas (
                    fecha_hora,
                    tipo,
                    ip_origen,
                    ip_destino,
                    nivel_riesgo,
                    puntuacion,
                    senales,
                    accion,
                    detalles,
                    estado_persistencia,
                    alertas_repetidas,
                    duracion_segundos
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                fecha_hora,
                tipo,
                ip_origen,
                ip_destino,
                nivel_riesgo,
                puntuacion,
                senales,
                accion,
                detalles,
                estado_persistencia,
                alertas_repetidas,
                duracion_segundos
            ))

            conexion.commit()

        return True

    except (sqlite3.Error, TypeError, ValueError) as error:

        print("\nError al guardar alerta en SQLite:", error)

        return False


# ==========================================
# CONSULTAR CANTIDAD DE ALERTAS
# ==========================================

def contar_alertas():

    with sqlite3.connect(ARCHIVO_BD) as conexion:

        cursor = conexion.cursor()

        cursor.execute(
            "SELECT COUNT(*) FROM alertas"
        )

        resultado = cursor.fetchone()

        return resultado[0]


# ==========================================
# CONSULTAR ULTIMAS ALERTAS
# ==========================================

def consultar_ultimas_alertas(limite=10):

    with sqlite3.connect(ARCHIVO_BD) as conexion:

        conexion.row_factory = sqlite3.Row

        cursor = conexion.cursor()

        cursor.execute("""
            SELECT *
            FROM alertas
            ORDER BY id DESC
            LIMIT ?
        """, (limite,))

        return [dict(fila) for fila in cursor.fetchall()]


# ==========================================
# CONSULTAR ESTADISTICAS POR NIVEL DE RIESGO
# ==========================================

def estadisticas_por_riesgo():

    with sqlite3.connect(ARCHIVO_BD) as conexion:

        conexion.row_factory = sqlite3.Row

        cursor = conexion.cursor()

        cursor.execute("""
            SELECT
                COALESCE(nivel_riesgo, 'DESCONOCIDO') AS nivel_riesgo,
                COUNT(*) AS cantidad
            FROM alertas
            GROUP BY COALESCE(nivel_riesgo, 'DESCONOCIDO')
            ORDER BY cantidad DESC
        """)

        return [dict(fila) for fila in cursor.fetchall()]


# ==========================================
# CONSULTAR ESTADISTICAS POR TIPO DE AMENAZA
# ==========================================

def estadisticas_por_tipo():

    with sqlite3.connect(ARCHIVO_BD) as conexion:

        conexion.row_factory = sqlite3.Row

        cursor = conexion.cursor()

        cursor.execute("""
            SELECT
                COALESCE(tipo, 'DESCONOCIDO') AS tipo,
                COUNT(*) AS cantidad
            FROM alertas
            GROUP BY COALESCE(tipo, 'DESCONOCIDO')
            ORDER BY cantidad DESC
        """)

        return [dict(fila) for fila in cursor.fetchall()]


# ==========================================
# BUSCAR ALERTAS CON FILTROS
# ==========================================

def buscar_alertas(ip=None, riesgo=None, limite=50):
    """
    Busca alertas en TODA la base de datos aplicando filtros opcionales.

    - ip: coincidencia parcial sobre ip_origen o ip_destino
    - riesgo: coincidencia parcial sobre nivel_riesgo (sin distinguir mayusculas)
    """

    condiciones = []
    parametros = []

    if ip:
        condiciones.append("(ip_origen LIKE ? OR ip_destino LIKE ?)")
        comodin = f"%{ip}%"
        parametros.extend([comodin, comodin])

    if riesgo:
        condiciones.append("UPPER(nivel_riesgo) LIKE UPPER(?)")
        parametros.append(f"%{riesgo}%")

    clausula = (
        "WHERE " + " AND ".join(condiciones)
        if condiciones else ""
    )

    parametros.append(limite)

    with sqlite3.connect(ARCHIVO_BD) as conexion:

        conexion.row_factory = sqlite3.Row

        cursor = conexion.cursor()

        cursor.execute(f"""
            SELECT *
            FROM alertas
            {clausula}
            ORDER BY id DESC
            LIMIT ?
        """, parametros)

        return [dict(fila) for fila in cursor.fetchall()]


# ==========================================
# CONSULTAR IPS MAS ACTIVAS
# ==========================================

def ips_mas_activas(limite=10):
    """Devuelve las IP de origen que mas alertas han generado."""

    with sqlite3.connect(ARCHIVO_BD) as conexion:

        conexion.row_factory = sqlite3.Row

        cursor = conexion.cursor()

        # El riesgo maximo se calcula por severidad real (no alfabetica)
        # mapeando cada nivel a un peso numerico.
        cursor.execute("""
            SELECT
                ip_origen,
                COUNT(*) AS cantidad,
                (
                    SELECT a2.nivel_riesgo
                    FROM alertas a2
                    WHERE a2.ip_origen = a.ip_origen
                    ORDER BY
                        CASE UPPER(COALESCE(a2.nivel_riesgo, ''))
                            WHEN 'CRITICO' THEN 4
                            WHEN 'ALTO' THEN 3
                            WHEN 'MEDIO' THEN 2
                            WHEN 'BAJO' THEN 1
                            ELSE 0
                        END DESC
                    LIMIT 1
                ) AS riesgo_max
            FROM alertas a
            WHERE ip_origen IS NOT NULL
            GROUP BY ip_origen
            ORDER BY cantidad DESC
            LIMIT ?
        """, (limite,))

        return [dict(fila) for fila in cursor.fetchall()]


# ==========================================
# CONSULTAR UNA ALERTA POR ID
# ==========================================

def consultar_alerta_por_id(id_alerta):
    """Devuelve el detalle completo de una alerta o None si no existe."""

    with sqlite3.connect(ARCHIVO_BD) as conexion:

        conexion.row_factory = sqlite3.Row

        cursor = conexion.cursor()

        cursor.execute("""
            SELECT *
            FROM alertas
            WHERE id = ?
        """, (id_alerta,))

        fila = cursor.fetchone()

        return dict(fila) if fila else None


# ==========================================
# EJECUCION DIRECTA
# ==========================================

if __name__ == "__main__":

    inicializar_bd()

    print("\n========== NETSHIELD DATABASE ==========")

    print("Base de datos:", ARCHIVO_BD)

    print("Conexión SQLite: correcta")

    print("Alertas almacenadas:", contar_alertas())

    print("\nColumnas de la tabla:")

    with sqlite3.connect(ARCHIVO_BD) as conexion:

        cursor = conexion.cursor()

        cursor.execute("PRAGMA table_info(alertas)")

        for columna in cursor.fetchall():

            print("-", columna[1])

    print("========================================")
