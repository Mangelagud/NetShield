
import csv
import os
import math
import joblib

from sklearn.ensemble import IsolationForest


ARCHIVO_CSV = "detection/traffic_baseline.csv"
ARCHIVO_MODELO = "detection/isolation_forest_model.joblib"

CARACTERISTICAS = [
    "paquetes",
    "paquetes_por_segundo",
    "bytes_totales",
    "bytes_por_segundo",
    "tamano_promedio",
    "tcp",
    "udp",
    "icmp",
    "puertos_destino_unicos",
    "paquetes_syn"
]


def cargar_datos():

    if not os.path.exists(ARCHIVO_CSV):
        raise FileNotFoundError(
            f"No se encontró el archivo: {ARCHIVO_CSV}"
        )

    datos = []

    with open(
        ARCHIVO_CSV,
        "r",
        newline="",
        encoding="utf-8"
    ) as archivo:

        lector = csv.DictReader(archivo)

        if not lector.fieldnames:
            raise ValueError("El CSV no contiene encabezados.")

        faltantes = [
            columna for columna in CARACTERISTICAS
            if columna not in lector.fieldnames
        ]

        if faltantes:
            raise ValueError(
                f"Faltan columnas en el CSV: {faltantes}"
            )

        for numero, fila in enumerate(lector, start=2):

            try:
                registro = [
                    float(fila[columna])
                    for columna in CARACTERISTICAS
                ]

                if not all(math.isfinite(valor) for valor in registro):
                    raise ValueError("Se encontró un valor no válido.")

                datos.append(registro)

            except (ValueError, TypeError, KeyError) as error:

                raise ValueError(
                    f"Error en la fila {numero}: {error}"
                )

    if len(datos) < 50:
        raise ValueError(
            "Se necesitan al menos 50 registros para entrenar."
        )

    return datos


def entrenar_modelo():

    print("\n========== NETSHIELD - ENTRENAMIENTO ML ==========")

    print("\nCargando conjunto de datos...")

    datos = cargar_datos()

    print("Registros cargados:", len(datos))
    print("Características:", len(CARACTERISTICAS))

    print("\nEntrenando Isolation Forest...")

    modelo = IsolationForest(
        n_estimators=200,
        contamination=0.05,
        random_state=42,
        n_jobs=-1
    )

    modelo.fit(datos)

    predicciones = modelo.predict(datos)

    normales = sum(prediccion == 1 for prediccion in predicciones)
    anomalias = sum(prediccion == -1 for prediccion in predicciones)

    paquete_modelo = {
        "modelo": modelo,
        "caracteristicas": CARACTERISTICAS
    }

    joblib.dump(paquete_modelo, ARCHIVO_MODELO)

    print("\n========== RESULTADO DEL ENTRENAMIENTO ==========")

    print("Algoritmo: Isolation Forest")
    print("Registros utilizados:", len(datos))
    print("Árboles:", 200)
    print("Contaminación configurada: 5%")

    print("\nClasificación del conjunto de entrenamiento:")
    print("Registros normales:", normales)
    print("Registros anómalos:", anomalias)

    print("\nModelo guardado correctamente:")
    print(ARCHIVO_MODELO)

    print("\nENTRENAMIENTO FINALIZADO")


if __name__ == "__main__":

    try:
        entrenar_modelo()

    except Exception as error:
        print("\nERROR EN EL ENTRENAMIENTO:", error)
