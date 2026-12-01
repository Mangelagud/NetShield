
from monitoring.network_scanner import escanear_red
from monitoring.packet_monitor import iniciar_monitoreo, firewall


# ==========================================
# SUBMENU: PREVENCION ACTIVA (IPS)
# ==========================================

def menu_ips():

    while True:

        estado = firewall.estado()

        print("\n===================================")
        print("      PREVENCION ACTIVA (IPS)")
        print("===================================")
        print(f"Estado: {'ACTIVO' if estado['activo'] else 'SIMULACION'}")
        print(f"Sistema: {estado['sistema']}")
        print(f"Bloqueo real disponible: {estado['soporta_bloqueo_real']}")
        print(f"Niveles que bloquean: {estado['niveles_bloqueo']}")
        print(f"IPs bloqueadas: {estado['ips_bloqueadas'] or 'ninguna'}")
        print("-----------------------------------")
        print("1. Activar bloqueo real (requiere admin)")
        print("2. Desactivar (volver a simulacion)")
        print("3. Listar IPs bloqueadas")
        print("4. Bloquear una IP manualmente")
        print("5. Desbloquear una IP")
        print("6. Volver al menu principal")

        opcion = input("\nSelecciona una opción: ")

        if opcion == "1":

            confirmar = input(
                "\nADVERTENCIA: el bloqueo real modificara el firewall "
                "de Windows.\nDebes ejecutar NetShield como administrador.\n"
                "¿Activar bloqueo real? (s/n): "
            )

            if confirmar.strip().lower() == "s":
                firewall.activo = True
                print("[IPS] Bloqueo real ACTIVADO.")
            else:
                print("[IPS] Operacion cancelada.")

        elif opcion == "2":

            firewall.activo = False
            print("[IPS] Bloqueo real DESACTIVADO. Modo simulacion.")

        elif opcion == "3":

            bloqueadas = firewall.listar_bloqueos()
            print("\nIPs bloqueadas:", bloqueadas or "ninguna")

        elif opcion == "4":

            ip = input("\nIP a bloquear: ").strip()
            if ip:
                firewall.bloquear_ip(ip, motivo="Bloqueo manual")

        elif opcion == "5":

            ip = input("\nIP a desbloquear: ").strip()
            if ip:
                firewall.desbloquear_ip(ip)

        elif opcion == "6":
            break

        else:
            print("Opción no válida.")


# ==========================================
# MENU PRINCIPAL
# ==========================================

def menu_principal():

    while True:

        print("\n===================================")
        print("             NETSHIELD")
        print("      MONITOREO DE RED LOCAL")
        print("===================================")

        print("1. Descubrir dispositivos")
        print("2. Monitorear tráfico")
        print("3. Prevención activa (IPS)")
        print("4. Salir")

        opcion = input("\nSelecciona una opción: ")

        if opcion == "1":

            try:
                escanear_red()

            except Exception as error:
                print(f"Error: {error}")

        elif opcion == "2":

            iniciar_monitoreo()

        elif opcion == "3":

            menu_ips()

        elif opcion == "4":

            print("Cerrando NetShield...")
            break

        else:

            print("Opción no válida.")


if __name__ == "__main__":
    menu_principal()
