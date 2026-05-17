#Proyecto2
import os

ip_vpn = {
    "192.168.1.10", "192.168.1.11", "192.168.1.12", "10.0.0.50", "10.0.0.51", "172.16.10.1"
}

ip_critico ={
    "192.168.1.10", "10.0.0.50", "192.168.1.55",
    "172.16.10.10", "200.50.10.1", "10.0.0.51"
}

ip_lista_negra ={
    "200.50.10.1", "172.16.10.10", "192.168.1.99", "10.0.0.51", "8.8.8.8"
}

#1- Dtencion de intrusos: En crítico y en lista negra
intrusos = ip_critico & ip_lista_negra

#2- Accseo no autorizado: En crítico pero NO pasaron por el VPN
acceso_no_autorizado = ip_critico - ip_vpn

#3- Monitoreo Global: Total de IPs únicas interactuasno
monitorio_global = ip_vpn | ip_critico | ip_lista_negra

#4 Anomalías de seguridad
anomalias = (ip_lista_negra & ip_vpn) - ip_critico

def validar_riesgo_ip(ip):
    """
    Determina si una IP representa un rigo alto
    y que pertenece a la lista negra y al servidor crítico. """
    if ip in ip_lista_negra and ip in ip_critico:
        return True
    return False

#Menu de opciones
def mostrar_menu():
    ejecutando = True
    while ejecutando:
        os.system("cls")
        print("Sistema de auditoria de seguridad de red")
        print("1. Ver detección de Intrusos")
        print("2. Ver acceso no autorizado")
        print("3. Ver monitoreo global")
        print("4. Ver anomalías de seguridad")
        print("5. Evaluar una Ip específica")
        print("6. Generar Reporte de validación consolidado")
        print("7. Salir")
        opcion = int (input("Seleccione una opción: "))

        if opcion == 1:
            print("Detección de Intrusos:")
            print(f"Ip sospechosas en el servidor critico ({len(intrusos)}): {intrusos}")
            for ip in intrusos:
                print(f" - {ip} representa un riesgo alto")
            input("\nPresione ENTER para continuar...")

        elif opcion == 2:
            print("Acceso no autorizado:")
            print(f"IPs en el servidor crítico sin pasar por VPN ({len(acceso_no_autorizado)}): {acceso_no_autorizado}")
            for ip in acceso_no_autorizado:
                print(f" - {ip} representa un riesgo alto")
            input("\nPresione ENTER para continuar...")

        elif opcion == 3:
            print("Monitoreo Global:")
            print(f"Registro histórico de todas las Ips detectadas({len(monitorio_global)}): {monitorio_global}")
            for ip in monitorio_global:
                print(f" - {ip}")
            input("\nPresione ENTER para continuar...")
            
        elif opcion == 4:
            print("Anomalías de seguridad:")
            print(f"IPs en lista negra que pasaron por VPN pero no son críticas ({len(anomalias)}): {anomalias}")
            if not anomalias:
                print(" - Ninguna IP cumple con esta condición con los datos actuales.")
            for ip in anomalias:
                print(f" - {ip} representa una anomalía de seguridad")
            input("\nPresione ENTER para continuar...")
            
        elif opcion == 5:
            ip_especifica = input("Ingrese la IP a evaluar: ").strip()
            if validar_riesgo_ip(ip_especifica):
                print(f"ALERTA: La IP {ip_especifica} representa un RIESGO ALTO")
            else:
                print(f"La IP {ip_especifica} no representa un riesgo alto.")
            input("\nPresione ENTER para continuar...")

        elif opcion == 6:
            print("Reporte de validación consolidado:")
            print(f"Total de IPs únicas detectadas: {len(monitorio_global)}")
            print(f"IPs en el servidor crítico sin pasar por VPN: {len(acceso_no_autorizado)}")
            print(f"IPs sospechosas en el servidor crítico: {len(intrusos)}")
            print(f"IPs en lista negra que pasaron por VPN pero no son críticas: {len(anomalias)}")
            input("\nPresione ENTER para continuar...")

        elif opcion == 7:
            print("Saliendo del sistema de auditoría de seguridad de red.")
            ejecutando = False

        else:
            print("Opción no válida. Por favor, inténtelo de nuevo.")
            input("\nPresione ENTER para continuar...")

# Ejecutar el programa
if __name__ == "__main__":
    mostrar_menu()
