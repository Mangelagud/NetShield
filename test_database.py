
import sqlite3
import json

RUTA_BD = "storage/netshield.db"

conexion = sqlite3.connect(RUTA_BD)
cursor = conexion.cursor()

cursor.execute("""
    SELECT
        id,
        fecha_hora,
        tipo,
        ip_origen,
        ip_destino,
        nivel_riesgo,
        puntuacion,
        senales,
        accion,
        detalles
    FROM alertas
    ORDER BY id DESC
    LIMIT 15
""")

alertas = cursor.fetchall()

print("\n========== ULTIMAS 15 ALERTAS ==========")

if not alertas:
    print("No hay alertas registradas.")

for alerta in alertas:

    (
        id_alerta,
        fecha,
        tipo,
        ip_origen,
        ip_destino,
        nivel,
        puntuacion,
        senales,
        accion,
        detalles
    ) = alerta

    print(f"\n========== ALERTA {id_alerta} ==========")
    print("Fecha:", fecha)
    print("Tipo:", tipo)
    print("IP origen:", ip_origen)
    print("IP destino:", ip_destino)
    print("Nivel:", nivel)
    print("Puntuación:", puntuacion)

    print("\nSEÑALES:")
    try:
        print(json.dumps(
            json.loads(senales),
            indent=4,
            ensure_ascii=False
        ))
    except (TypeError, json.JSONDecodeError):
        print(senales)

    print("\nDETALLES:")
    try:
        print(json.dumps(
            json.loads(detalles),
            indent=4,
            ensure_ascii=False
        ))
    except (TypeError, json.JSONDecodeError):
        print(detalles)

conexion.close()
