import sqlite3

# -----------------------------
# VULNERABILIDAD 1 (detectada por reglas estándar de Semgrep)
# Uso inseguro de eval()
# -----------------------------
def calcular_expresion(expr):
    # Semgrep detectará: python.lang.security.eval-detected
    return eval(expr)


# -----------------------------
# VULNERABILIDAD 2 (detectada por reglas estándar de Semgrep)
# SQL Injection por concatenación directa del input
# -----------------------------
def obtener_usuario(nombre):
    conn = sqlite3.connect("usuarios.db")
    cursor = conn.cursor()

    # Semgrep detectará: python.lang.security.sql-injection
    query = "SELECT * FROM usuarios WHERE nombre = '" + nombre + "'"
    cursor.execute(query)

    resultado = cursor.fetchone()
    conn.close()
    return resultado


# -----------------------------
# VULNERABILIDAD 3 (para la regla personalizada)
# Queremos detectar cualquier uso de debug_log()
# -----------------------------
def procesar_datos(datos):
    debug_log("Procesando datos sensibles: " + str(datos))  # <-- Regla YAML detectará esto
    return datos.upper()
