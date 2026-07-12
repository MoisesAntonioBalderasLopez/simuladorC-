/*
 * ============================================================================
 *  SIMULADOR DE SISTEMA OPERATIVO - CONTROLADOR INDUSTRIAL
 *  Gestión de Almacenamiento y Mecanismos de Seguridad
 * ============================================================================
 *  Contexto: Equipo industrial que monitorea sensores (temperatura, vibración,
 *  humedad), registra eventos (encendido, alertas, fallas, accesos) y gestiona
 *  archivos de datos en disco simulado.
 *
 *  Componentes:
 *    1. Acceso Seguro        - Login con roles y permisos
 *    2. Registro y Monitoreo - Log de eventos con detección de intrusos
 *    3. Solicitudes de Disco - Algoritmo SCAN vs FCFS
 *    4. Asignación de Espacio - Contigua vs Indexada
 *
 *  Compilar: gcc simulador.c -o simulador.exe
 *  Ejecutar: ./simulador.exe
 * ============================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ============================================================================
 *  CONSTANTES Y DEFINICIONES
 * ============================================================================ */

#define MAX_USUARIOS      3
#define MAX_INTENTOS      3
#define MAX_LOG           100
#define MAX_SOLICITUDES   20
#define TOTAL_BLOQUES     20
#define MAX_ARCHIVOS      10
#define MAX_NOMBRE        30
#define MAX_DESC          100
#define DISCO_PISTAS      200

/* Códigos de color ANSI para la consola */
#define COLOR_ROJO     "\033[1;31m"
#define COLOR_VERDE    "\033[1;32m"
#define COLOR_AMARILLO "\033[1;33m"
#define COLOR_AZUL     "\033[1;34m"
#define COLOR_MAGENTA  "\033[1;35m"
#define COLOR_CYAN     "\033[1;36m"
#define COLOR_BLANCO   "\033[1;37m"
#define COLOR_RESET    "\033[0m"

/* ============================================================================
 *  COMPONENTE 1: ACCESO SEGURO - Estructuras
 * ============================================================================ */

/* Roles del sistema */
typedef enum {
    ROL_ADMIN,      /* Leer, Escribir, Administrar */
    ROL_TECNICO,    /* Leer, Escribir */
    ROL_USUARIO     /* Solo Leer */
} Rol;

/* Permisos */
typedef enum {
    PERM_LEER,
    PERM_ESCRIBIR,
    PERM_ADMINISTRAR
} Permiso;

/* Estructura de usuario */
typedef struct {
    char nombre[MAX_NOMBRE];
    char contrasena[MAX_NOMBRE];
    Rol rol;
} Usuario;

/* ============================================================================
 *  COMPONENTE 2: REGISTRO Y MONITOREO - Estructuras
 * ============================================================================ */

/* Tipos de evento */
typedef enum {
    EVT_LOGIN_OK,
    EVT_LOGIN_FAIL,
    EVT_ACCESO_DENEGADO,
    EVT_ARCHIVO_CREADO,
    EVT_ARCHIVO_LEIDO,
    EVT_ARCHIVO_ELIMINADO,
    EVT_ALERTA_MONITOREO,
    EVT_ALERTA_INTRUSOS
} TipoEvento;

/* Estructura de evento del log */
typedef struct {
    char timestamp[22];
    TipoEvento tipo;
    char usuario[MAX_NOMBRE];
    char descripcion[MAX_DESC];
} EventoLog;

/* ============================================================================
 *  COMPONENTE 4: ASIGNACIÓN DE ESPACIO - Estructuras
 * ============================================================================ */

/* Archivo en asignación contigua */
typedef struct {
    char nombre[MAX_NOMBRE];
    int inicio;       /* Bloque de inicio */
    int longitud;     /* Cantidad de bloques */
    int activo;       /* 1 = existe, 0 = eliminado */
} ArchivoContiguo;

/* Archivo en asignación indexada */
typedef struct {
    char nombre[MAX_NOMBRE];
    int bloqueIndice;                /* Bloque que guarda el índice */
    int bloquesDatos[TOTAL_BLOQUES]; /* Bloques de datos */
    int numBloques;                  /* Cantidad de bloques de datos */
    int activo;
} ArchivoIndexado;

/* ============================================================================
 *  VARIABLES GLOBALES
 * ============================================================================ */

/* --- Usuarios del sistema --- */
Usuario usuarios[MAX_USUARIOS] = {
    {"admin",    "admin123", ROL_ADMIN},
    {"tecnico",  "tec456",   ROL_TECNICO},
    {"operador", "op789",    ROL_USUARIO}
};

/* --- Sesión actual --- */
int sesionActiva = 0;          /* 1 si hay sesión activa */
int usuarioActualIdx = -1;     /* Índice del usuario logueado */

/* --- Log de eventos --- */
EventoLog logEventos[MAX_LOG];
int totalEventos = 0;
int fallosConsecutivos = 0;    /* Contador para detección de intrusos */

/* --- Asignación contigua --- */
int discoContiguo[TOTAL_BLOQUES];              /* 0=libre, 1=ocupado */
ArchivoContiguo archivosContiguos[MAX_ARCHIVOS];
int numArchivosContiguos = 0;

/* --- Asignación indexada --- */
int discoIndexado[TOTAL_BLOQUES];              /* 0=libre, 1=ocupado */
ArchivoIndexado archivosIndexados[MAX_ARCHIVOS];
int numArchivosIndexados = 0;

/* ============================================================================
 *  FUNCIONES AUXILIARES
 * ============================================================================ */

/* Obtener timestamp actual como string */
void obtenerTimestamp(char *buffer, int tam) {
    time_t ahora = time(NULL);
    struct tm *t = localtime(&ahora);
    snprintf(buffer, tam, "%04d-%02d-%02d %02d:%02d:%02d",
             t->tm_year + 1900, t->tm_mon + 1, t->tm_mday,
             t->tm_hour, t->tm_min, t->tm_sec);
}

/* Nombre del rol como string */
const char* nombreRol(Rol r) {
    switch (r) {
        case ROL_ADMIN:   return "Admin";
        case ROL_TECNICO: return "Tecnico";
        case ROL_USUARIO: return "Usuario";
        default:          return "Desconocido";
    }
}

/* Nombre del tipo de evento como string */
const char* nombreEvento(TipoEvento t) {
    switch (t) {
        case EVT_LOGIN_OK:         return "LOGIN_OK";
        case EVT_LOGIN_FAIL:       return "LOGIN_FAIL";
        case EVT_ACCESO_DENEGADO:  return "ACCESO_DENEGADO";
        case EVT_ARCHIVO_CREADO:   return "ARCHIVO_CREADO";
        case EVT_ARCHIVO_LEIDO:    return "ARCHIVO_LEIDO";
        case EVT_ARCHIVO_ELIMINADO:return "ARCHIVO_ELIMINADO";
        case EVT_ALERTA_MONITOREO: return "ALERTA_MONITOREO";
        case EVT_ALERTA_INTRUSOS:  return "ALERTA_INTRUSOS";
        default:                   return "DESCONOCIDO";
    }
}

/* Verificar si un rol tiene un permiso */
int tienePermiso(Rol rol, Permiso perm) {
    switch (rol) {
        case ROL_ADMIN:
            return 1; /* Admin tiene todos los permisos */
        case ROL_TECNICO:
            return (perm == PERM_LEER || perm == PERM_ESCRIBIR);
        case ROL_USUARIO:
            return (perm == PERM_LEER);
        default:
            return 0;
    }
}

/* Limpiar buffer de entrada */
void limpiarBuffer(void) {
    int c;
    while ((c = getchar()) != '\n' && c != EOF);
}

/* Pausa - esperar Enter */
void pausar(void) {
    printf("\n  Presiona ENTER para continuar...");
    limpiarBuffer();
}

/* Línea decorativa */
void lineaDoble(int ancho) {
    printf("  ");
    for (int i = 0; i < ancho; i++) printf("=");
    printf("\n");
}

void lineaSimple(int ancho) {
    printf("  ");
    for (int i = 0; i < ancho; i++) printf("-");
    printf("\n");
}

/* ============================================================================
 *  COMPONENTE 2: REGISTRO Y MONITOREO - Funciones
 * ============================================================================ */

/* Registrar un evento en el log */
void registrarEvento(TipoEvento tipo, const char *usuario, const char *descripcion) {
    if (totalEventos >= MAX_LOG) {
        printf(COLOR_AMARILLO "  [!] Log lleno, no se pueden registrar mas eventos.\n" COLOR_RESET);
        return;
    }

    EventoLog *evt = &logEventos[totalEventos];
    obtenerTimestamp(evt->timestamp, sizeof(evt->timestamp));
    evt->tipo = tipo;
    strncpy(evt->usuario, usuario, MAX_NOMBRE - 1);
    evt->usuario[MAX_NOMBRE - 1] = '\0';
    strncpy(evt->descripcion, descripcion, MAX_DESC - 1);
    evt->descripcion[MAX_DESC - 1] = '\0';
    totalEventos++;

    /* Regla de detección: 3 fallos consecutivos */
    if (tipo == EVT_LOGIN_FAIL) {
        fallosConsecutivos++;
        if (fallosConsecutivos >= 3) {
            printf(COLOR_ROJO "\n  ╔══════════════════════════════════════════════════╗\n");
            printf("  ║  !! ALERTA DE SEGURIDAD !!                      ║\n");
            printf("  ║  Se detectaron 3 inicios de sesion fallidos      ║\n");
            printf("  ║  consecutivos. Posible intento de intrusion.     ║\n");
            printf("  ╚══════════════════════════════════════════════════╝\n" COLOR_RESET);

            /* Registrar la alerta */
            if (totalEventos < MAX_LOG) {
                EventoLog *alerta = &logEventos[totalEventos];
                obtenerTimestamp(alerta->timestamp, sizeof(alerta->timestamp));
                alerta->tipo = EVT_ALERTA_INTRUSOS;
                strncpy(alerta->usuario, "SISTEMA", MAX_NOMBRE - 1);
                snprintf(alerta->descripcion, MAX_DESC,
                         "ALERTA: 3 intentos fallidos consecutivos - posible intrusion");
                totalEventos++;
            }
            fallosConsecutivos = 0;
        }
    } else if (tipo == EVT_LOGIN_OK) {
        fallosConsecutivos = 0; /* Resetear contador si login exitoso */
    }
}

/* Mostrar el log completo */
void mostrarLog(void) {
    printf(COLOR_CYAN "\n  ╔══════════════════════════════════════════════════════════════════════════════════════╗\n");
    printf("  ║                         REGISTRO DE EVENTOS (SECURITY LOG)                          ║\n");
    printf("  ╚══════════════════════════════════════════════════════════════════════════════════════╝\n" COLOR_RESET);

    if (totalEventos == 0) {
        printf(COLOR_AMARILLO "  No hay eventos registrados.\n" COLOR_RESET);
        return;
    }

    printf("  %-4s %-20s %-18s %-12s %s\n", "#", "TIMESTAMP", "TIPO", "USUARIO", "DESCRIPCION");
    lineaSimple(88);

    for (int i = 0; i < totalEventos; i++) {
        const char *color = COLOR_BLANCO;
        if (logEventos[i].tipo == EVT_LOGIN_FAIL || logEventos[i].tipo == EVT_ACCESO_DENEGADO)
            color = COLOR_AMARILLO;
        if (logEventos[i].tipo == EVT_ALERTA_INTRUSOS)
            color = COLOR_ROJO;
        if (logEventos[i].tipo == EVT_LOGIN_OK || logEventos[i].tipo == EVT_ARCHIVO_CREADO)
            color = COLOR_VERDE;

        printf("  %s%-4d %-20s %-18s %-12s %s%s\n",
               color, i + 1,
               logEventos[i].timestamp,
               nombreEvento(logEventos[i].tipo),
               logEventos[i].usuario,
               logEventos[i].descripcion,
               COLOR_RESET);
    }
    printf("\n  Total de eventos: %d\n", totalEventos);
}

/* ============================================================================
 *  COMPONENTE 1: ACCESO SEGURO - Funciones
 * ============================================================================ */

/* Proceso de inicio de sesión */
void iniciarSesion(void) {
    char usr[MAX_NOMBRE], pwd[MAX_NOMBRE];
    int intentos = 0;

    printf(COLOR_CYAN "\n  ╔══════════════════════════════════════════════════╗\n");
    printf("  ║            ACCESO AL SISTEMA INDUSTRIAL          ║\n");
    printf("  ╚══════════════════════════════════════════════════╝\n" COLOR_RESET);

    printf(COLOR_BLANCO "  Usuarios disponibles:\n");
    printf("  %-12s %-12s %-10s %-25s\n", "Usuario", "Contrasena", "Rol", "Permisos");
    lineaSimple(55);
    printf("  %-12s %-12s %-10s %-25s\n", "admin",    "admin123", "Admin",   "Leer/Escribir/Administrar");
    printf("  %-12s %-12s %-10s %-25s\n", "tecnico",  "tec456",   "Tecnico", "Leer/Escribir");
    printf("  %-12s %-12s %-10s %-25s\n" COLOR_RESET, "operador", "op789",   "Usuario", "Solo Leer");

    while (intentos < MAX_INTENTOS) {
        printf("\n  Intento %d de %d\n", intentos + 1, MAX_INTENTOS);
        printf("  Usuario: ");
        scanf("%29s", usr);
        printf("  Contrasena: ");
        scanf("%29s", pwd);

        /* Buscar usuario */
        int encontrado = 0;
        for (int i = 0; i < MAX_USUARIOS; i++) {
            if (strcmp(usuarios[i].nombre, usr) == 0 &&
                strcmp(usuarios[i].contrasena, pwd) == 0) {
                encontrado = 1;
                sesionActiva = 1;
                usuarioActualIdx = i;

                printf(COLOR_VERDE "\n  [OK] Bienvenido, %s (Rol: %s)\n" COLOR_RESET,
                       usr, nombreRol(usuarios[i].rol));

                char desc[MAX_DESC];
                snprintf(desc, MAX_DESC, "Inicio de sesion exitoso - Rol: %s", nombreRol(usuarios[i].rol));
                registrarEvento(EVT_LOGIN_OK, usr, desc);
                return;
            }
        }

        if (!encontrado) {
            intentos++;
            printf(COLOR_ROJO "  [X] Usuario o contrasena incorrectos.\n" COLOR_RESET);
            char desc[MAX_DESC];
            snprintf(desc, MAX_DESC, "Intento fallido #%d con usuario: %s", intentos, usr);
            registrarEvento(EVT_LOGIN_FAIL, usr, desc);
        }
    }

    printf(COLOR_ROJO "\n  [!!] Se agotaron los %d intentos. Acceso bloqueado.\n" COLOR_RESET, MAX_INTENTOS);
}

/* Verificar permiso y registrar acceso denegado si no lo tiene */
int verificarPermiso(Permiso perm) {
    if (!sesionActiva) {
        printf(COLOR_ROJO "  [!] Debe iniciar sesion primero.\n" COLOR_RESET);
        return 0;
    }

    if (!tienePermiso(usuarios[usuarioActualIdx].rol, perm)) {
        const char *nombrePerm;
        switch (perm) {
            case PERM_LEER:        nombrePerm = "LEER"; break;
            case PERM_ESCRIBIR:    nombrePerm = "ESCRIBIR"; break;
            case PERM_ADMINISTRAR: nombrePerm = "ADMINISTRAR"; break;
            default:               nombrePerm = "DESCONOCIDO"; break;
        }
        printf(COLOR_ROJO "\n  ╔══════════════════════════════════════════════════╗\n");
        printf("  ║              ** ACCESO DENEGADO **                ║\n");
        printf("  ╚══════════════════════════════════════════════════╝\n" COLOR_RESET);
        printf(COLOR_AMARILLO "  Su rol (%s) no tiene permiso para: %s\n" COLOR_RESET,
               nombreRol(usuarios[usuarioActualIdx].rol), nombrePerm);

        char desc[MAX_DESC];
        snprintf(desc, MAX_DESC, "Acceso denegado: permiso %s no disponible para rol %s",
                 nombrePerm, nombreRol(usuarios[usuarioActualIdx].rol));
        registrarEvento(EVT_ACCESO_DENEGADO, usuarios[usuarioActualIdx].nombre, desc);
        return 0;
    }
    return 1;
}

/* Cerrar sesión */
void cerrarSesion(void) {
    if (sesionActiva) {
        printf(COLOR_VERDE "  [OK] Sesion de '%s' cerrada.\n" COLOR_RESET,
               usuarios[usuarioActualIdx].nombre);
        sesionActiva = 0;
        usuarioActualIdx = -1;
    } else {
        printf(COLOR_AMARILLO "  No hay sesion activa.\n" COLOR_RESET);
    }
}

/* ============================================================================
 *  COMPONENTE 3: ATENCIÓN DE SOLICITUDES DE DISCO - Funciones
 * ============================================================================ */

/* Función auxiliar para comparación en qsort */
int compararEnteros(const void *a, const void *b) {
    return (*(int *)a - *(int *)b);
}

/* Algoritmo FCFS (First Come First Served) */
int ejecutarFCFS(int solicitudes[], int n, int posInicial) {
    int movimiento = 0;
    int posActual = posInicial;

    printf(COLOR_CYAN "\n  --- Algoritmo FCFS (First Come, First Served) ---\n" COLOR_RESET);
    printf("  Posicion inicial del cabezal: %d\n\n", posInicial);
    printf("  %-6s %-15s %-15s %-15s\n", "Paso", "Solicitud", "Desplazamiento", "Pos. Cabezal");
    lineaSimple(55);

    for (int i = 0; i < n; i++) {
        int desp = abs(solicitudes[i] - posActual);
        movimiento += desp;
        printf("  %-6d %-15d %-15d %-15d\n", i + 1, solicitudes[i], desp, solicitudes[i]);
        posActual = solicitudes[i];
    }

    lineaSimple(55);
    printf(COLOR_AMARILLO "  Movimiento total FCFS: %d pistas\n" COLOR_RESET, movimiento);
    return movimiento;
}

/* Algoritmo SCAN (Elevator) */
int ejecutarSCAN(int solicitudes[], int n, int posInicial, int direccion) {
    int movimiento = 0;
    int posActual = posInicial;
    /* Variables para construir el orden SCAN */

    printf(COLOR_CYAN "\n  --- Algoritmo SCAN (Elevator) ---\n" COLOR_RESET);
    printf("  Posicion inicial del cabezal: %d\n", posInicial);
    printf("  Direccion inicial: %s\n\n", direccion ? "ARRIBA (hacia pistas mayores)" : "ABAJO (hacia pistas menores)");

    /* Copiar y ordenar solicitudes */
    int soloSolicitudes[MAX_SOLICITUDES];
    for (int i = 0; i < n; i++) soloSolicitudes[i] = solicitudes[i];
    qsort(soloSolicitudes, n, sizeof(int), compararEnteros);

    /* Construir el orden de atención SCAN */
    int orden[MAX_SOLICITUDES + 2];
    int numOrden = 0;

    if (direccion) {
        /* Hacia arriba: atender las >= posInicial, luego las < posInicial en reversa */
        for (int i = 0; i < n; i++) {
            if (soloSolicitudes[i] >= posInicial)
                orden[numOrden++] = soloSolicitudes[i];
        }
        /* Llegar al extremo */
        orden[numOrden++] = DISCO_PISTAS - 1;
        /* Ahora hacia abajo */
        for (int i = n - 1; i >= 0; i--) {
            if (soloSolicitudes[i] < posInicial)
                orden[numOrden++] = soloSolicitudes[i];
        }
    } else {
        /* Hacia abajo: atender las <= posInicial en reversa, luego las > posInicial */
        for (int i = n - 1; i >= 0; i--) {
            if (soloSolicitudes[i] <= posInicial)
                orden[numOrden++] = soloSolicitudes[i];
        }
        /* Llegar al extremo */
        orden[numOrden++] = 0;
        /* Ahora hacia arriba */
        for (int i = 0; i < n; i++) {
            if (soloSolicitudes[i] > posInicial)
                orden[numOrden++] = soloSolicitudes[i];
        }
    }

    printf("  %-6s %-15s %-15s %-15s\n", "Paso", "Solicitud", "Desplazamiento", "Pos. Cabezal");
    lineaSimple(55);

    for (int i = 0; i < numOrden; i++) {
        int desp = abs(orden[i] - posActual);
        movimiento += desp;
        printf("  %-6d %-15d %-15d %-15d\n", i + 1, orden[i], desp, orden[i]);
        posActual = orden[i];
    }

    lineaSimple(55);
    printf(COLOR_VERDE "  Movimiento total SCAN: %d pistas\n" COLOR_RESET, movimiento);
    return movimiento;
}

/* Menú de solicitudes de disco */
void menuSolicitudesDisco(void) {
    int solicitudes[MAX_SOLICITUDES];
    int n, posInicial, direccion;

    printf(COLOR_CYAN "\n  ╔══════════════════════════════════════════════════╗\n");
    printf("  ║      ATENCION DE SOLICITUDES DE DISCO            ║\n");
    printf("  ║      Algoritmo SCAN vs FCFS                      ║\n");
    printf("  ╚══════════════════════════════════════════════════╝\n" COLOR_RESET);
    printf("  Disco simulado: %d pistas (0 a %d)\n\n", DISCO_PISTAS, DISCO_PISTAS - 1);

    printf("  Posicion actual del cabezal (0-%d): ", DISCO_PISTAS - 1);
    scanf("%d", &posInicial);

    printf("  Numero de solicitudes (max %d): ", MAX_SOLICITUDES);
    scanf("%d", &n);
    if (n > MAX_SOLICITUDES) n = MAX_SOLICITUDES;
    if (n <= 0) { printf(COLOR_ROJO "  Numero invalido.\n" COLOR_RESET); return; }

    printf("  Ingrese las %d solicitudes (pistas):\n", n);
    for (int i = 0; i < n; i++) {
        printf("    Solicitud %d: ", i + 1);
        scanf("%d", &solicitudes[i]);
    }

    printf("  Direccion inicial SCAN (1=Arriba, 0=Abajo): ");
    scanf("%d", &direccion);

    /* Ejecutar ambos algoritmos */
    int movFCFS = ejecutarFCFS(solicitudes, n, posInicial);
    int movSCAN = ejecutarSCAN(solicitudes, n, posInicial, direccion);

    /* Comparación */
    printf(COLOR_MAGENTA "\n  ╔══════════════════════════════════════════════════╗\n");
    printf("  ║             COMPARACION DE EFICIENCIA             ║\n");
    printf("  ╠══════════════════════════════════════════════════╣\n");
    printf("  ║  Algoritmo  │  Movimiento Total                  ║\n");
    printf("  ╠══════════════════════════════════════════════════╣\n");
    printf("  ║  FCFS       │  %-5d pistas                      ║\n", movFCFS);
    printf("  ║  SCAN       │  %-5d pistas                      ║\n", movSCAN);
    printf("  ╠══════════════════════════════════════════════════╣\n");

    if (movSCAN < movFCFS) {
        int ahorro = movFCFS - movSCAN;
        float porcent = ((float)ahorro / movFCFS) * 100.0f;
        printf("  ║  SCAN es mas eficiente por %d pistas (%.1f%%)   ║\n", ahorro, porcent);
    } else if (movFCFS < movSCAN) {
        int ahorro = movSCAN - movFCFS;
        float porcent = ((float)ahorro / movSCAN) * 100.0f;
        printf("  ║  FCFS es mas eficiente por %d pistas (%.1f%%)   ║\n", ahorro, porcent);
    } else {
        printf("  ║  Ambos algoritmos tienen el mismo rendimiento    ║\n");
    }
    printf("  ╚══════════════════════════════════════════════════╝\n" COLOR_RESET);

    printf(COLOR_BLANCO "\n  ** Por que SCAN suele ser mejor? **\n");
    printf("  SCAN (Elevator) mueve el cabezal en una sola direccion\n");
    printf("  atendiendo solicitudes en el camino, reduciendo movimientos\n");
    printf("  innecesarios. FCFS atiende en orden de llegada sin optimizar\n");
    printf("  el recorrido, causando movimientos erraticos del cabezal.\n" COLOR_RESET);
}

/* ============================================================================
 *  COMPONENTE 4: ASIGNACIÓN DE ESPACIO - Funciones
 * ============================================================================ */

/* Visualizar el disco (bloques) */
void mostrarDisco(int disco[], int total) {
    printf("\n  Estado del disco (%d bloques):\n", total);
    printf("  Bloque:  ");
    for (int i = 0; i < total; i++) printf("%-3d", i);
    printf("\n  Estado:  ");
    for (int i = 0; i < total; i++) {
        if (disco[i] == 0)
            printf(COLOR_VERDE "[ ]" COLOR_RESET);
        else
            printf(COLOR_ROJO "[X]" COLOR_RESET);
    }
    printf("\n  Leyenda: ");
    printf(COLOR_VERDE "[ ] = Libre  " COLOR_RESET);
    printf(COLOR_ROJO "[X] = Ocupado\n" COLOR_RESET);
}

/* ---- ASIGNACIÓN CONTIGUA ---- */

void inicializarDiscoContiguo(void) {
    for (int i = 0; i < TOTAL_BLOQUES; i++) discoContiguo[i] = 0;
    numArchivosContiguos = 0;
}

/* Buscar espacio contiguo libre */
int buscarEspacioContiguo(int tamano) {
    int consecutivos = 0;
    for (int i = 0; i < TOTAL_BLOQUES; i++) {
        if (discoContiguo[i] == 0) {
            consecutivos++;
            if (consecutivos == tamano)
                return i - tamano + 1; /* Retorna posición de inicio */
        } else {
            consecutivos = 0;
        }
    }
    return -1; /* No hay espacio contiguo */
}

void crearArchivoContiguo(const char *nombre, int tamano) {
    if (numArchivosContiguos >= MAX_ARCHIVOS) {
        printf(COLOR_ROJO "  [!] Limite de archivos alcanzado.\n" COLOR_RESET);
        return;
    }

    int inicio = buscarEspacioContiguo(tamano);
    if (inicio == -1) {
        printf(COLOR_ROJO "  [!] No hay espacio contiguo de %d bloques disponible.\n" COLOR_RESET, tamano);
        printf(COLOR_AMARILLO "  Esto demuestra el problema de FRAGMENTACION EXTERNA:\n");
        printf("  Puede haber bloques libres suficientes, pero NO consecutivos.\n" COLOR_RESET);
        return;
    }

    /* Asignar bloques */
    for (int i = inicio; i < inicio + tamano; i++)
        discoContiguo[i] = 1;

    ArchivoContiguo *arch = &archivosContiguos[numArchivosContiguos++];
    strncpy(arch->nombre, nombre, MAX_NOMBRE - 1);
    arch->nombre[MAX_NOMBRE - 1] = '\0';
    arch->inicio = inicio;
    arch->longitud = tamano;
    arch->activo = 1;

    printf(COLOR_VERDE "  [OK] Archivo '%s' creado: bloques %d a %d (%d bloques)\n" COLOR_RESET,
           nombre, inicio, inicio + tamano - 1, tamano);

    if (sesionActiva) {
        char desc[MAX_DESC];
        snprintf(desc, MAX_DESC, "Archivo contiguo '%s' creado (%d bloques)", nombre, tamano);
        registrarEvento(EVT_ARCHIVO_CREADO, usuarios[usuarioActualIdx].nombre, desc);
    }
}

void eliminarArchivoContiguo(const char *nombre) {
    for (int i = 0; i < numArchivosContiguos; i++) {
        if (archivosContiguos[i].activo && strcmp(archivosContiguos[i].nombre, nombre) == 0) {
            /* Liberar bloques */
            for (int j = archivosContiguos[i].inicio;
                 j < archivosContiguos[i].inicio + archivosContiguos[i].longitud; j++) {
                discoContiguo[j] = 0;
            }
            archivosContiguos[i].activo = 0;
            printf(COLOR_VERDE "  [OK] Archivo '%s' eliminado. Bloques %d a %d liberados.\n" COLOR_RESET,
                   nombre, archivosContiguos[i].inicio,
                   archivosContiguos[i].inicio + archivosContiguos[i].longitud - 1);

            if (sesionActiva) {
                char desc[MAX_DESC];
                snprintf(desc, MAX_DESC, "Archivo contiguo '%s' eliminado", nombre);
                registrarEvento(EVT_ARCHIVO_ELIMINADO, usuarios[usuarioActualIdx].nombre, desc);
            }
            return;
        }
    }
    printf(COLOR_ROJO "  [!] Archivo '%s' no encontrado.\n" COLOR_RESET, nombre);
}

void mostrarTablaContigua(void) {
    printf(COLOR_CYAN "\n  Tabla de Asignacion Contigua:\n" COLOR_RESET);
    printf("  %-15s %-10s %-10s %-10s\n", "Archivo", "Inicio", "Longitud", "Estado");
    lineaSimple(50);
    int hayArchivos = 0;
    for (int i = 0; i < numArchivosContiguos; i++) {
        if (archivosContiguos[i].activo) {
            printf("  %-15s %-10d %-10d %sActivo%s\n",
                   archivosContiguos[i].nombre,
                   archivosContiguos[i].inicio,
                   archivosContiguos[i].longitud,
                   COLOR_VERDE, COLOR_RESET);
            hayArchivos = 1;
        }
    }
    if (!hayArchivos) printf("  (sin archivos)\n");
}

/* ---- ASIGNACIÓN INDEXADA ---- */

void inicializarDiscoIndexado(void) {
    for (int i = 0; i < TOTAL_BLOQUES; i++) discoIndexado[i] = 0;
    numArchivosIndexados = 0;
}

/* Buscar un bloque libre */
int buscarBloqueLibre(int disco[]) {
    for (int i = 0; i < TOTAL_BLOQUES; i++) {
        if (disco[i] == 0) return i;
    }
    return -1;
}

/* Contar bloques libres */
int contarBloquesLibres(int disco[]) {
    int libres = 0;
    for (int i = 0; i < TOTAL_BLOQUES; i++) {
        if (disco[i] == 0) libres++;
    }
    return libres;
}

void crearArchivoIndexado(const char *nombre, int tamano) {
    if (numArchivosIndexados >= MAX_ARCHIVOS) {
        printf(COLOR_ROJO "  [!] Limite de archivos alcanzado.\n" COLOR_RESET);
        return;
    }

    /* Necesitamos tamano bloques de datos + 1 bloque indice */
    int necesarios = tamano + 1;
    if (contarBloquesLibres(discoIndexado) < necesarios) {
        printf(COLOR_ROJO "  [!] No hay suficientes bloques libres. Necesarios: %d, Libres: %d\n" COLOR_RESET,
               necesarios, contarBloquesLibres(discoIndexado));
        return;
    }

    ArchivoIndexado *arch = &archivosIndexados[numArchivosIndexados];
    strncpy(arch->nombre, nombre, MAX_NOMBRE - 1);
    arch->nombre[MAX_NOMBRE - 1] = '\0';
    arch->numBloques = tamano;
    arch->activo = 1;

    /* Asignar bloque índice */
    int bi = buscarBloqueLibre(discoIndexado);
    discoIndexado[bi] = 1;
    arch->bloqueIndice = bi;

    /* Asignar bloques de datos */
    for (int i = 0; i < tamano; i++) {
        int bd = buscarBloqueLibre(discoIndexado);
        discoIndexado[bd] = 1;
        arch->bloquesDatos[i] = bd;
    }

    numArchivosIndexados++;

    printf(COLOR_VERDE "  [OK] Archivo '%s' creado:\n" COLOR_RESET, nombre);
    printf("       Bloque indice: %d\n", arch->bloqueIndice);
    printf("       Bloques datos: ");
    for (int i = 0; i < tamano; i++) {
        printf("%d ", arch->bloquesDatos[i]);
    }
    printf("(%d bloques)\n", tamano);

    if (sesionActiva) {
        char desc[MAX_DESC];
        snprintf(desc, MAX_DESC, "Archivo indexado '%s' creado (%d bloques)", nombre, tamano);
        registrarEvento(EVT_ARCHIVO_CREADO, usuarios[usuarioActualIdx].nombre, desc);
    }
}

void eliminarArchivoIndexado(const char *nombre) {
    for (int i = 0; i < numArchivosIndexados; i++) {
        if (archivosIndexados[i].activo && strcmp(archivosIndexados[i].nombre, nombre) == 0) {
            /* Liberar bloque índice */
            discoIndexado[archivosIndexados[i].bloqueIndice] = 0;
            /* Liberar bloques de datos */
            for (int j = 0; j < archivosIndexados[i].numBloques; j++) {
                discoIndexado[archivosIndexados[i].bloquesDatos[j]] = 0;
            }
            archivosIndexados[i].activo = 0;
            printf(COLOR_VERDE "  [OK] Archivo '%s' eliminado.\n" COLOR_RESET, nombre);

            if (sesionActiva) {
                char desc[MAX_DESC];
                snprintf(desc, MAX_DESC, "Archivo indexado '%s' eliminado", nombre);
                registrarEvento(EVT_ARCHIVO_ELIMINADO, usuarios[usuarioActualIdx].nombre, desc);
            }
            return;
        }
    }
    printf(COLOR_ROJO "  [!] Archivo '%s' no encontrado.\n" COLOR_RESET, nombre);
}

void mostrarTablaIndexada(void) {
    printf(COLOR_CYAN "\n  Tabla de Asignacion Indexada:\n" COLOR_RESET);
    printf("  %-15s %-12s %-30s %-10s\n", "Archivo", "Blq.Indice", "Bloques de Datos", "Estado");
    lineaSimple(70);
    int hayArchivos = 0;
    for (int i = 0; i < numArchivosIndexados; i++) {
        if (archivosIndexados[i].activo) {
            printf("  %-15s %-12d ", archivosIndexados[i].nombre, archivosIndexados[i].bloqueIndice);
            for (int j = 0; j < archivosIndexados[i].numBloques; j++) {
                printf("%d ", archivosIndexados[i].bloquesDatos[j]);
            }
            printf("%*s%sActivo%s\n",
                   30 - archivosIndexados[i].numBloques * 3 > 0 ? 30 - archivosIndexados[i].numBloques * 3 : 1, "",
                   COLOR_VERDE, COLOR_RESET);
            hayArchivos = 1;
        }
    }
    if (!hayArchivos) printf("  (sin archivos)\n");
}

/* Demostración automática de asignación de espacio */
void demoAsignacionEspacio(void) {
    int opcion;

    printf(COLOR_CYAN "\n  ╔══════════════════════════════════════════════════╗\n");
    printf("  ║        ASIGNACION DE ESPACIO EN DISCO            ║\n");
    printf("  ║     Contigua vs Indexada (%d bloques)             ║\n", TOTAL_BLOQUES);
    printf("  ╚══════════════════════════════════════════════════╝\n" COLOR_RESET);

    inicializarDiscoContiguo();
    inicializarDiscoIndexado();

    do {
        printf(COLOR_BLANCO "\n  ── Menu de Asignacion de Espacio ──\n" COLOR_RESET);
        printf("  1. Demo automatica (crear/eliminar archivos)\n");
        printf("  2. Crear archivo manualmente (Contigua)\n");
        printf("  3. Eliminar archivo (Contigua)\n");
        printf("  4. Crear archivo manualmente (Indexada)\n");
        printf("  5. Eliminar archivo (Indexada)\n");
        printf("  6. Ver estado de ambos discos\n");
        printf("  7. Comparacion de metodos\n");
        printf("  0. Volver al menu principal\n");
        printf("  Opcion: ");
        scanf("%d", &opcion);

        switch (opcion) {
            case 1: {
                /* Demo automática */
                printf(COLOR_MAGENTA "\n  ══════════════════════════════════════════\n");
                printf("  ═══ DEMOSTRACION: ASIGNACION CONTIGUA ═══\n");
                printf("  ══════════════════════════════════════════\n" COLOR_RESET);

                inicializarDiscoContiguo();
                printf("\n  Paso 1: Crear archivos de sensores...\n");
                crearArchivoContiguo("temp.dat", 3);
                crearArchivoContiguo("vibra.dat", 4);
                crearArchivoContiguo("humid.dat", 2);
                crearArchivoContiguo("alertas.log", 5);
                mostrarTablaContigua();
                mostrarDisco(discoContiguo, TOTAL_BLOQUES);

                printf(COLOR_AMARILLO "\n  Paso 2: Eliminar archivos intermedios...\n" COLOR_RESET);
                eliminarArchivoContiguo("vibra.dat");
                eliminarArchivoContiguo("humid.dat");
                mostrarTablaContigua();
                mostrarDisco(discoContiguo, TOTAL_BLOQUES);

                printf(COLOR_AMARILLO "\n  Paso 3: Intentar crear archivo grande (5 bloques)...\n" COLOR_RESET);
                printf("  Hay %d bloques libres en total, pero estan fragmentados:\n",
                       TOTAL_BLOQUES - 3 - 5); /* temp(3) + alertas(5) = 8 ocupados */
                crearArchivoContiguo("backup.dat", 5);
                printf(COLOR_AMARILLO "  ^ Esto demuestra la FRAGMENTACION EXTERNA\n" COLOR_RESET);

                printf(COLOR_MAGENTA "\n  ══════════════════════════════════════════\n");
                printf("  ═══ DEMOSTRACION: ASIGNACION INDEXADA ═══\n");
                printf("  ══════════════════════════════════════════\n" COLOR_RESET);

                inicializarDiscoIndexado();
                printf("\n  Paso 1: Crear los mismos archivos...\n");
                crearArchivoIndexado("temp.dat", 3);
                crearArchivoIndexado("vibra.dat", 4);
                crearArchivoIndexado("humid.dat", 2);
                crearArchivoIndexado("alertas.log", 5);
                mostrarTablaIndexada();
                mostrarDisco(discoIndexado, TOTAL_BLOQUES);

                printf(COLOR_AMARILLO "\n  Paso 2: Eliminar archivos intermedios...\n" COLOR_RESET);
                eliminarArchivoIndexado("vibra.dat");
                eliminarArchivoIndexado("humid.dat");
                mostrarTablaIndexada();
                mostrarDisco(discoIndexado, TOTAL_BLOQUES);

                printf(COLOR_VERDE "\n  Paso 3: Crear archivo grande (5 bloques)...\n" COLOR_RESET);
                crearArchivoIndexado("backup.dat", 5);
                printf(COLOR_VERDE "  ^ La asignacion indexada NO sufre fragmentacion externa!\n" COLOR_RESET);
                mostrarTablaIndexada();
                mostrarDisco(discoIndexado, TOTAL_BLOQUES);
                break;
            }
            case 2: {
                char nombre[MAX_NOMBRE];
                int tam;
                printf("  Nombre del archivo: ");
                scanf("%29s", nombre);
                printf("  Tamano (bloques): ");
                scanf("%d", &tam);
                crearArchivoContiguo(nombre, tam);
                mostrarTablaContigua();
                mostrarDisco(discoContiguo, TOTAL_BLOQUES);
                break;
            }
            case 3: {
                char nombre[MAX_NOMBRE];
                mostrarTablaContigua();
                printf("  Nombre del archivo a eliminar: ");
                scanf("%29s", nombre);
                eliminarArchivoContiguo(nombre);
                mostrarDisco(discoContiguo, TOTAL_BLOQUES);
                break;
            }
            case 4: {
                char nombre[MAX_NOMBRE];
                int tam;
                printf("  Nombre del archivo: ");
                scanf("%29s", nombre);
                printf("  Tamano (bloques de datos): ");
                scanf("%d", &tam);
                crearArchivoIndexado(nombre, tam);
                mostrarTablaIndexada();
                mostrarDisco(discoIndexado, TOTAL_BLOQUES);
                break;
            }
            case 5: {
                char nombre[MAX_NOMBRE];
                mostrarTablaIndexada();
                printf("  Nombre del archivo a eliminar: ");
                scanf("%29s", nombre);
                eliminarArchivoIndexado(nombre);
                mostrarDisco(discoIndexado, TOTAL_BLOQUES);
                break;
            }
            case 6:
                printf(COLOR_MAGENTA "\n  ═══ DISCO CONTIGUO ═══\n" COLOR_RESET);
                mostrarTablaContigua();
                mostrarDisco(discoContiguo, TOTAL_BLOQUES);
                printf("  Bloques libres: %d\n", contarBloquesLibres(discoContiguo));

                printf(COLOR_MAGENTA "\n  ═══ DISCO INDEXADO ═══\n" COLOR_RESET);
                mostrarTablaIndexada();
                mostrarDisco(discoIndexado, TOTAL_BLOQUES);
                printf("  Bloques libres: %d\n", contarBloquesLibres(discoIndexado));
                break;
            case 7:
                printf(COLOR_CYAN "\n  ╔══════════════════════════════════════════════════════════════════╗\n");
                printf("  ║           COMPARACION: CONTIGUA vs INDEXADA                     ║\n");
                printf("  ╠══════════════════════════════════════════════════════════════════╣\n");
                printf("  ║ Criterio            │ Contigua          │ Indexada              ║\n");
                printf("  ╠══════════════════════════════════════════════════════════════════╣\n");
                printf("  ║ Acceso secuencial   │ Muy rapido        │ Rapido                ║\n");
                printf("  ║ Acceso directo      │ Rapido            │ Requiere indice       ║\n");
                printf("  ║ Fragmentacion ext.  │ SI (problema)     │ NO                    ║\n");
                printf("  ║ Fragmentacion int.  │ Minima            │ Minima                ║\n");
                printf("  ║ Uso de espacio      │ Desperdicio       │ 1 bloque extra/archivo║\n");
                printf("  ║ Crecimiento archivo │ Dificil           │ Facil                 ║\n");
                printf("  ║ Complejidad         │ Simple            │ Moderada              ║\n");
                printf("  ╚══════════════════════════════════════════════════════════════════╝\n" COLOR_RESET);

                printf(COLOR_BLANCO "\n  Conclusion:\n");
                printf("  - Asignacion CONTIGUA: Ideal para archivos de tamano fijo y acceso\n");
                printf("    rapido, pero sufre fragmentacion externa al crear/eliminar archivos.\n");
                printf("  - Asignacion INDEXADA: Mas flexible, permite archivos dispersos y\n");
                printf("    crece facilmente, pero usa un bloque extra por archivo (indice).\n" COLOR_RESET);
                break;
            case 0:
                break;
            default:
                printf(COLOR_ROJO "  Opcion invalida.\n" COLOR_RESET);
        }
    } while (opcion != 0);
}

/* ============================================================================
 *  MENÚ PRINCIPAL
 * ============================================================================ */

void mostrarMenuPrincipal(void) {
    printf(COLOR_CYAN "\n  ╔══════════════════════════════════════════════════╗\n");
    printf("  ║    SIMULADOR DE SISTEMA OPERATIVO INDUSTRIAL     ║\n");
    printf("  ║    Gestion de Almacenamiento y Seguridad          ║\n");
    printf("  ╠══════════════════════════════════════════════════╣\n" COLOR_RESET);

    if (sesionActiva) {
        printf(COLOR_VERDE "  ║  Sesion: %-15s Rol: %-15s ║\n" COLOR_RESET,
               usuarios[usuarioActualIdx].nombre,
               nombreRol(usuarios[usuarioActualIdx].rol));
        printf(COLOR_CYAN "  ╠══════════════════════════════════════════════════╣\n" COLOR_RESET);
    }

    printf(COLOR_BLANCO "  ║  1. Iniciar Sesion                               ║\n");
    printf("  ║  2. Registro y Monitoreo (Ver Log)               ║\n");
    printf("  ║  3. Atencion de Solicitudes de Disco (SCAN)      ║\n");
    printf("  ║  4. Asignacion de Espacio en Disco               ║\n");
    printf("  ║  5. Simular lectura de sensores                  ║\n");
    printf("  ║  6. Cerrar Sesion                                ║\n");
    printf("  ║  0. Salir                                        ║\n" COLOR_RESET);
    printf(COLOR_CYAN "  ╚══════════════════════════════════════════════════╝\n" COLOR_RESET);
    printf("  Opcion: ");
}

/* Simular lectura de sensores (genera eventos de monitoreo) */
void simularSensores(void) {
    printf(COLOR_CYAN "\n  ╔══════════════════════════════════════════════════╗\n");
    printf("  ║         LECTURA DE SENSORES INDUSTRIALES          ║\n");
    printf("  ╚══════════════════════════════════════════════════╝\n" COLOR_RESET);

    srand((unsigned)time(NULL));

    float temp = 20.0f + (float)(rand() % 600) / 10.0f;   /* 20.0 - 80.0 */
    float vibra = (float)(rand() % 100) / 10.0f;           /* 0.0 - 10.0  */
    float humid = 30.0f + (float)(rand() % 500) / 10.0f;   /* 30.0 - 80.0 */

    printf("\n  Sensor             Valor        Estado\n");
    lineaSimple(50);

    /* Temperatura */
    const char *estTemp = (temp > 60.0f) ? COLOR_ROJO "ALERTA" COLOR_RESET : COLOR_VERDE "Normal" COLOR_RESET;
    printf("  Temperatura        %.1f C       %s\n", temp, estTemp);

    /* Vibración */
    const char *estVib = (vibra > 7.0f) ? COLOR_ROJO "ALERTA" COLOR_RESET : COLOR_VERDE "Normal" COLOR_RESET;
    printf("  Vibracion          %.1f mm/s    %s\n", vibra, estVib);

    /* Humedad */
    const char *estHum = (humid > 70.0f) ? COLOR_AMARILLO "Precaucion" COLOR_RESET : COLOR_VERDE "Normal" COLOR_RESET;
    printf("  Humedad            %.1f %%       %s\n", humid, estHum);

    /* Registrar evento */
    char desc[MAX_DESC];
    snprintf(desc, MAX_DESC, "Temp=%.1fC Vibra=%.1fmm/s Humid=%.1f%%", temp, vibra, humid);

    if (temp > 60.0f || vibra > 7.0f) {
        registrarEvento(EVT_ALERTA_MONITOREO,
                        sesionActiva ? usuarios[usuarioActualIdx].nombre : "SISTEMA",
                        desc);
        printf(COLOR_ROJO "\n  [!!] Se genero una ALERTA de monitoreo registrada en el log.\n" COLOR_RESET);
    } else {
        registrarEvento(EVT_ARCHIVO_LEIDO,
                        sesionActiva ? usuarios[usuarioActualIdx].nombre : "SISTEMA",
                        desc);
        printf(COLOR_VERDE "\n  [OK] Lectura registrada en el log.\n" COLOR_RESET);
    }
}

/* ============================================================================
 *  FUNCIÓN PRINCIPAL
 * ============================================================================ */

int main(void) {
    int opcion;

    /* Habilitar colores ANSI en Windows */
    #ifdef _WIN32
    system("chcp 65001 > nul 2>&1");
    system(""); /* Habilita secuencias ANSI en cmd */
    #endif

    printf(COLOR_CYAN "\n");
    printf("  ╔══════════════════════════════════════════════════╗\n");
    printf("  ║                                                  ║\n");
    printf("  ║   SIMULADOR DE SISTEMA OPERATIVO INDUSTRIAL      ║\n");
    printf("  ║   Gestion de Almacenamiento y Seguridad          ║\n");
    printf("  ║                                                  ║\n");
    printf("  ║   Contexto: Controlador Industrial               ║\n");
    printf("  ║   Sensores: Temperatura, Vibracion, Humedad      ║\n");
    printf("  ║                                                  ║\n");
    printf("  ╚══════════════════════════════════════════════════╝\n" COLOR_RESET);

    /* Registrar evento de encendido */
    registrarEvento(EVT_ALERTA_MONITOREO, "SISTEMA", "Sistema industrial encendido - inicio de operaciones");

    do {
        mostrarMenuPrincipal();
        if (scanf("%d", &opcion) != 1) {
            printf(COLOR_ROJO "  Entrada invalida.\n" COLOR_RESET);
            limpiarBuffer();
            continue;
        }

        switch (opcion) {
            case 1:
                if (sesionActiva) {
                    printf(COLOR_AMARILLO "  Ya hay una sesion activa (%s). Cierre sesion primero.\n" COLOR_RESET,
                           usuarios[usuarioActualIdx].nombre);
                } else {
                    iniciarSesion();
                }
                break;

            case 2:
                /* Ver log: requiere al menos permiso de lectura */
                if (!sesionActiva) {
                    printf(COLOR_ROJO "  [!] Debe iniciar sesion primero.\n" COLOR_RESET);
                } else if (verificarPermiso(PERM_LEER)) {
                    mostrarLog();
                }
                break;

            case 3:
                /* Solicitudes de disco: requiere permiso de lectura */
                if (!sesionActiva) {
                    printf(COLOR_ROJO "  [!] Debe iniciar sesion primero.\n" COLOR_RESET);
                } else if (verificarPermiso(PERM_LEER)) {
                    menuSolicitudesDisco();
                }
                break;

            case 4:
                /* Asignación de espacio: requiere permiso de escritura */
                if (!sesionActiva) {
                    printf(COLOR_ROJO "  [!] Debe iniciar sesion primero.\n" COLOR_RESET);
                } else if (verificarPermiso(PERM_ESCRIBIR)) {
                    demoAsignacionEspacio();
                }
                break;

            case 5:
                /* Simular sensores: requiere permiso de lectura */
                if (!sesionActiva) {
                    printf(COLOR_ROJO "  [!] Debe iniciar sesion primero.\n" COLOR_RESET);
                } else if (verificarPermiso(PERM_LEER)) {
                    simularSensores();
                }
                break;

            case 6:
                cerrarSesion();
                break;

            case 0:
                printf(COLOR_CYAN "\n  Sistema industrial apagado. Hasta pronto.\n\n" COLOR_RESET);
                break;

            default:
                printf(COLOR_ROJO "  Opcion no valida.\n" COLOR_RESET);
        }
    } while (opcion != 0);

    return 0;
}
