# Simulador de Sistema Operativo — Controlador Industrial

---

## 1. Diseño del Simulador

### Contexto

El simulador representa un **controlador industrial** que monitorea sensores (temperatura, vibración, humedad), registra eventos del sistema y gestiona archivos de datos en un disco simulado. Se implementó en lenguaje C y corre en consola con menús interactivos.

### Menú Principal

```
╔══════════════════════════════════════════════════╗
║    SIMULADOR DE SISTEMA OPERATIVO INDUSTRIAL     ║
║    Gestión de Almacenamiento y Seguridad         ║
╠══════════════════════════════════════════════════╣
║  1. Iniciar Sesión                               ║
║  2. Registro y Monitoreo (Ver Log)               ║
║  3. Atención de Solicitudes de Disco (SCAN)      ║
║  4. Asignación de Espacio en Disco               ║
║  5. Simular lectura de sensores                  ║
║  6. Cerrar Sesión                                ║
║  0. Salir                                        ║
╚══════════════════════════════════════════════════╝
```

### Descripción de cada módulo

**Opción 1 — Acceso Seguro (Iniciar Sesión):**  
Solicita usuario y contraseña con un máximo de 3 intentos. El sistema maneja tres roles con permisos diferenciados:

| Rol       | Leer | Escribir | Administrar |
|-----------|------|----------|-------------|
| Admin     | ✅   | ✅       | ✅          |
| Técnico   | ✅   | ✅       | ❌          |
| Usuario   | ✅   | ❌       | ❌          |

Si un usuario intenta realizar una acción sin permiso, se muestra "Acceso Denegado" y se registra en el log. **Resultado:** acceso concedido o denegado según credenciales y rol.

**Opción 2 — Registro y Monitoreo (Ver Log):**  
Muestra una tabla con todos los eventos registrados en el sistema (login exitoso/fallido, accesos denegados, archivos creados/eliminados, alertas). Cada evento incluye timestamp, tipo, usuario y descripción. Además, si se detectan **3 intentos de login fallidos consecutivos**, el sistema genera automáticamente una **ALERTA DE SEGURIDAD** por posible intrusión. **Resultado:** tabla completa del log de eventos.

**Opción 3 — Atención de Solicitudes de Disco (SCAN vs FCFS):**  
El usuario ingresa la posición del cabezal, una lista de solicitudes (pistas) y la dirección inicial. El programa ejecuta el algoritmo **SCAN (Elevator)** y también **FCFS (First Come First Served)** para compararlos. **Resultado:** tabla paso a paso con el orden de atención, desplazamiento por cada solicitud, movimiento total del cabezal y una comparación porcentual de eficiencia entre ambos algoritmos.

**Opción 4 — Asignación de Espacio en Disco:**  
Simula un disco de 20 bloques con dos métodos de asignación:
- **Contigua:** los bloques deben ser consecutivos. Sufre fragmentación externa.
- **Indexada:** cada archivo tiene un bloque índice que apunta a bloques dispersos. No sufre fragmentación.

Incluye una demostración automática que crea archivos, elimina algunos, e intenta crear uno nuevo para evidenciar la fragmentación. **Resultado:** visualización gráfica del disco (bloques libres/ocupados), tablas de asignación y comparación de ventajas/desventajas.

**Opción 5 — Simular Lectura de Sensores:**  
Genera lecturas aleatorias de temperatura, vibración y humedad. Si los valores superan los umbrales, genera alertas de monitoreo registradas en el log. **Resultado:** tabla de lecturas con estado (normal/alerta).

---

## 2. Evidencias de Ejecución

### 2.1 Login correcto e incorrecto

📸 **CAPTURA 1 — Login correcto:**  
*(Pegar aquí captura de: iniciar sesión con usuario "admin" y contraseña "admin123", donde se muestra "Bienvenido, admin (Rol: Admin)")*

📸 **CAPTURA 2 — Login incorrecto:**  
*(Pegar aquí captura de: ingresar credenciales incorrectas donde se muestra "Usuario o contrasena incorrectos")*

---

### 2.2 Acceso denegado por permisos

📸 **CAPTURA 3 — Acceso denegado:**  
*(Pegar aquí captura de: iniciar sesión como "operador" (rol Usuario) e intentar entrar a la opción 4 (Asignación de Espacio), donde se muestra "ACCESO DENEGADO" porque el rol Usuario no tiene permiso de ESCRIBIR)*

---

### 2.3 Log registrando eventos

📸 **CAPTURA 4 — Log de eventos:**  
*(Pegar aquí captura de: seleccionar la opción 2 (Ver Log) donde se muestra la tabla con varios eventos registrados: LOGIN_OK, LOGIN_FAIL, ACCESO_DENEGADO, ARCHIVO_CREADO, etc., cada uno con su timestamp)*

---

### 2.4 Alerta por intentos fallidos

📸 **CAPTURA 5 — Alerta de seguridad:**  
*(Pegar aquí captura de: intentar hacer login 3 veces con credenciales incorrectas, donde al tercer fallo aparece la ALERTA DE SEGURIDAD "Se detectaron 3 inicios de sesión fallidos consecutivos. Posible intento de intrusión.")*

---

### 2.5 Ejecución del algoritmo de disco con resultado

📸 **CAPTURA 6 — Algoritmo SCAN vs FCFS:**  
*(Pegar aquí captura de: ejecutar la opción 3 con solicitudes de ejemplo (ej: posición inicial 50, solicitudes 98, 183, 37, 122, 14, 124, 65, 67), donde se muestran las tablas de FCFS y SCAN con el orden de atención, y al final la comparación de movimiento total y porcentaje de eficiencia)*

---

### 2.6 Asignación contigua vs indexada con ejemplo

📸 **CAPTURA 7 — Asignación contigua (fragmentación):**  
*(Pegar aquí captura de: la demo automática (opción 1 dentro del menú de Asignación) mostrando la parte CONTIGUA: creación de archivos, eliminación de intermedios, y el fallo al intentar crear uno nuevo por fragmentación externa)*

📸 **CAPTURA 8 — Asignación indexada (sin fragmentación):**  
*(Pegar aquí captura de: la misma demo automática mostrando la parte INDEXADA: creación de archivos, eliminación de intermedios, y la creación exitosa del archivo nuevo porque no hay fragmentación)*

---

## 3. Análisis Breve

### ¿Qué aprendí?

- **Sobre acceso seguro:** Aprendí que la autenticación con límite de intentos y la asignación de roles con permisos específicos son mecanismos fundamentales de cualquier sistema operativo. No basta con pedir contraseña; es necesario definir qué puede hacer cada usuario según su nivel de privilegio, y registrar cada intento para detectar patrones sospechosos.

- **Sobre el log y monitoreo:** Comprendí la importancia de registrar cada evento del sistema con timestamps. La regla de detección de 3 fallos consecutivos es una técnica simple pero efectiva que se usa en sistemas reales (como el bloqueo de cuentas en bancos o servidores).

- **Sobre planificación de disco:** Entendí que el orden en que se atienden las solicitudes de disco tiene un impacto directo en el rendimiento. No es lo mismo atenderlas en orden de llegada (FCFS) que optimizar el recorrido del cabezal (SCAN).

- **Sobre asignación de espacio:** Aprendí que existe un compromiso entre la velocidad de acceso y la flexibilidad. La asignación contigua es rápida pero rígida; la indexada es flexible pero usa espacio extra.

### ¿Qué decisión fue más eficiente/segura y por qué?

| Decisión | Opción más eficiente | ¿Por qué? |
|----------|---------------------|-----------|
| Algoritmo de disco | **SCAN** | Mueve el cabezal en una sola dirección atendiendo solicitudes en el camino, como un elevador. FCFS atiende en orden de llegada sin optimizar, causando que el cabezal vaya y regrese innecesariamente. En las pruebas, SCAN redujo el movimiento total significativamente. |
| Asignación de espacio | **Indexada** | Aunque consume un bloque extra por archivo (bloque índice), elimina la fragmentación externa. En un controlador industrial donde constantemente se crean y eliminan archivos de sensores, la asignación contigua generaría fragmentación rápidamente, impidiendo la creación de archivos nuevos aunque haya espacio libre. |
| Seguridad | **Roles + detección de intrusos** | La combinación de roles con permisos diferenciados y la detección automática de 3 fallos consecutivos proporciona dos capas de protección: control de acceso preventivo y detección reactiva de amenazas. En un entorno industrial, un acceso no autorizado puede comprometer la operación física del equipo. |
