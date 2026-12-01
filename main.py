
from monitoring.network_scanner import escanear_red
from monitoring.packet_monitor import iniciar_monitoreo


def menu_principal():

    while True:

        print("\n===================================")
        print("             NETSHIELD")
        print("      MONITOREO DE RED LOCAL")
        print("===================================")

        print("1. Descubrir dispositivos")
        print("2. Monitorear tráfico")
        print("3. Salir")

        opcion = input("\nSelecciona una opción: ")

        if opcion == "1":

            try:
                escanear_red()

            except Exception as error:
                print(f"Error: {error}")

        elif opcion == "2":

            iniciar_monitoreo()

        elif opcion == "3":

            print("Cerrando NetShield...")
            break

        else:

            print("Opción no válida.")


if __name__ == "__main__":
    menu_principal()
