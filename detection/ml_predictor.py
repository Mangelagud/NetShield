
import os
import joblib


ARCHIVO_MODELO = "detection/isolation_forest_model.joblib"


class DetectorAnomaliasML:

    def __init__(self):

        if not os.path.exists(ARCHIVO_MODELO):
            raise FileNotFoundError(
                "No se encontró el modelo de Isolation Forest."
            )

        paquete = joblib.load(ARCHIVO_MODELO)

        self.modelo = paquete["modelo"]
        self.caracteristicas = paquete["caracteristicas"]

        print("Detector ML NetShield iniciado.")
        print("Características cargadas:", len(self.caracteristicas))

    def analizar(self, datos):

        try:

            vector = [
                float(datos[caracteristica])
                for caracteristica in self.caracteristicas
            ]

            prediccion = self.modelo.predict([vector])[0]
            puntuacion = self.modelo.decision_function([vector])[0]

            if prediccion == -1:

                return {
                    "tipo": "ANOMALIA_ML",
                    "estado": "ANOMALO",
                    "puntuacion": round(float(puntuacion), 4)
                }

            return {
                "tipo": "ANALISIS_ML",
                "estado": "NORMAL",
                "puntuacion": round(float(puntuacion), 4)
            }

        except (KeyError, ValueError, TypeError) as error:

            raise ValueError(
                f"Error al analizar las características: {error}"
            )
