# SecureGuard — Architecture Decision Records (ADR)

## ADR-001: Uso de Agentes Autonomos con Human-in-the-Loop obligatorio

**Estado:** Aceptado  
**Fecha:** 2025-05-28

### Contexto

SecureGuard necesita automatizar el analisis de seguridad y la propuesta de correcciones para reducir la carga sobre los equipos de seguridad. Sin embargo, las correcciones automaticas de codigo sin supervision representan un riesgo operativo inaceptable: un fix incorrecto puede romper funcionalidad en produccion.

### Decision

Los agentes de SecureGuard tienen autonomia completa para analizar codigo, generar correcciones y crear Pull Requests. El merge de cualquier PR es responsabilidad exclusiva de un humano. Esta regla es inmutable y se aplica mediante:

1. El metodo `merge_pull_request()` no existe en `GitHubService`.
2. La GitHub App no tiene el permiso `administration` necesario para forzar merges.
3. El Motor de Politicas bloquea cualquier tarea de tipo `MERGE_PR`.
4. El audit log registra como anomalia cualquier intento de invocar una accion de merge.

### Consecuencias

- Los equipos mantienen control total sobre que cambios llegan a sus ramas principales.
- El tiempo de remediacion es mayor que en un sistema totalmente automatizado.
- La confianza del equipo en la plataforma es mas alta al no existir riesgo de cambios no supervisados.

---

## ADR-002: Modelo LLM — claude-sonnet-4-6 con contexto minimo

**Estado:** Aceptado  
**Fecha:** 2025-05-28

### Contexto

La plataforma necesita un LLM para razonar sobre vulnerabilidades de seguridad y generar diffs de correccion precisos. Las consideraciones principales son: calidad del razonamiento de seguridad, costo por llamada, y minimizacion de datos de codigo fuente enviados a un tercero.

### Decision

- Modelo: `claude-sonnet-4-6` (balance optimo entre capacidad de razonamiento y costo).
- Limite de contexto de codigo: maximo 100 lineas por llamada.
- Prompt caching habilitado para el system prompt estatico (reduccion de costos ~60-80% en llamadas repetidas).
- El Agente de Remediacion extrae solo el snippet relevante mas contexto inmediato; nunca el archivo completo ni el repositorio.
- Los secretos detectados NUNCA se incluyen en el contexto enviado al LLM (se envian enmascarados).

### Consecuencias

- Reduccion de riesgo de exfiltracion de propiedad intelectual via API de terceros.
- El LLM puede carecer de contexto suficiente en casos de vulnerabilidades que abarcan multiples archivos. En esos casos, el agente genera una recomendacion de analisis manual en lugar de un diff automatico.
- Los costos de API son predecibles y acotados.

---

## ADR-003: Sandbox Docker efimero para herramientas de analisis

**Estado:** Aceptado  
**Fecha:** 2025-05-28

### Contexto

Las herramientas de analisis (Semgrep, Bandit, Gitleaks, etc.) ejecutan codigo arbitrario sobre repositorios de los que no se puede garantizar la benignidad. Un repositorio malicioso podria intentar comprometer el entorno de analisis.

### Decision

Todo analisis ocurre en contenedores Docker efimeros con las siguientes restricciones:

- Creados de cero por cada scan; destruidos inmediatamente al finalizar.
- Red deshabilitada (`--network none`) excepto para el worker DAST que tiene acceso solo a la URL objetivo autorizada.
- Filesystem read-only excepto `/tmp/workspace` (directorio de analisis).
- Sin acceso a secretos del host ni del sistema SecureGuard.
- Limites: `--memory 2g --cpus 2`.
- Timeout maximo: 15 minutos (`--stop-timeout 900`).
- Usuario no-root dentro del contenedor.

### Consecuencias

- Overhead de tiempo por creacion de contenedor (~5-10 segundos por scan).
- Mayor superficie de mantenimiento (imagen Docker de analizadores debe mantenerse actualizada).
- Garantia de aislamiento: un repositorio malicioso no puede comprometer el sistema SecureGuard.

---

## ADR-004: Enmascaramiento de secretos en toda la cadena

**Estado:** Aceptado  
**Fecha:** 2025-05-28

### Contexto

SecureGuard detecta secretos hardcodeados (tokens, passwords, claves API). Al detectar un secreto real, existe el riesgo de que ese valor se propague por los sistemas: logs, base de datos, Slack, LLM.

### Decision

La funcion `mask_secret(value: str) -> str` se aplica SIEMPRE antes de persistir, loguear o transmitir cualquier secreto detectado:

```python
def mask_secret(value: str) -> str:
    if not value or len(value) < 8:
        return "****"
    return value[:4] + "****" + value[-2:]
```

- El valor completo del secreto NUNCA se almacena en PostgreSQL.
- El valor completo del secreto NUNCA se envia a Slack.
- El valor completo del secreto NUNCA se incluye en el contexto del LLM.
- El fingerprint SHA-256 del secreto se almacena para deduplicacion de findings.
- Los logs de structlog aplican `mask_secret()` a cualquier campo de tipo `secret_value`.

### Consecuencias

- Si se necesita verificar manualmente si un secreto especifico fue detectado, se compara el fingerprint SHA-256.
- El equipo de seguridad debe rotar el secreto basandose en la descripcion del tipo y ubicacion, no en el valor mostrado.
- Reduccion de riesgo de exposicion secundaria de credenciales.

---

## ADR-005: RBAC con tres roles fijos

**Estado:** Aceptado  
**Fecha:** 2025-05-28

### Contexto

La plataforma necesita control de acceso para garantizar que solo usuarios autorizados puedan iniciar scans, aprobar remediaciones o modificar politicas.

### Decision

Tres roles con permisos fijos:

| Permiso | Developer | Security Analyst | Admin |
|---------|-----------|-----------------|-------|
| Ver dashboard y findings | Si | Si | Si |
| Iniciar scan manual | Si (repos propios) | Si (todos) | Si |
| Aprobar remediacion CRITICAL | No | Si | Si |
| Rechazar/cerrar findings | No | Si | Si |
| Modificar politicas de gobernanza | No | No | Si |
| Gestionar usuarios y roles | No | No | Si |
| Ver audit log completo | No | Parcial | Si |
| Conectar/desconectar repositorios | No | Si | Si |

Los roles se asignan por usuario en la tabla `user_roles` de PostgreSQL. El JWT incluye el rol como claim y se re-valida en cada request contra la DB (cache de 60 segundos en Redis).

### Consecuencias

- Modelo de roles simple, facil de auditar y explicar al equipo.
- Si se necesitan permisos granulares adicionales en el futuro, el esquema debe evolucionar a ABAC (Attribute-Based Access Control).

---

## ADR-006: Cola de tareas Celery con queues dedicadas por tipo de agente

**Estado:** Aceptado  
**Fecha:** 2025-05-28

### Contexto

Los diferentes tipos de analisis tienen caracteristicas muy distintas de duracion y consumo de recursos. Un scan DAST puede tardar 10 minutos mientras que un scan de secretos tarda 30 segundos. Si comparten cola, los scans rapidos quedan bloqueados detras de los lentos.

### Decision

Ocho queues Celery dedicadas: `orchestrator`, `sast`, `secrets`, `dependencies`, `dast`, `remediation`, `testing`, `reporting`.

- Cada queue tiene workers dedicados con concurrencia ajustada a sus necesidades.
- `dast` queue: concurrencia 2 (limitado por recursos de ZAP).
- `sast` queue: concurrencia 4 (CPU-bound, ajustar segun cores disponibles).
- `secrets` queue: concurrencia 8 (I/O-bound, rapido).
- `remediation` queue: concurrencia 4 (limitado por rate limit de Anthropic API).

### Consecuencias

- Mayor complejidad operativa (8 tipos de workers a monitorear).
- Escalado independiente por tipo de carga.
- Visibilidad clara de cuellos de botella por queue en metricas de Celery/Flower.

---

## ADR-007: PostgreSQL como unica fuente de verdad, Redis solo como cache

**Estado:** Aceptado  
**Fecha:** 2025-05-28

### Contexto

Redis es mas rapido que PostgreSQL pero no ofrece las mismas garantias de durabilidad y consistencia. Si Redis se pierde, no debe haber perdida de datos del negocio.

### Decision

- PostgreSQL es la unica fuente de verdad para todos los datos del dominio (findings, scans, PRs, politicas, audit logs).
- Redis almacena exclusivamente: colas Celery (mensajes en transito), tokens de GitHub App (TTL 55 min), resultados intermedios de tasks Celery (TTL 24 horas), rate limiting counters.
- Si Redis se pierde completamente, el sistema puede reiniciarse con perdida maxima de: tasks en cola no procesadas y tokens de GitHub (se regeneran automaticamente). No hay perdida de findings ni audit logs.

### Consecuencias

- Mayor latencia en operaciones que requieren PostgreSQL vs Redis.
- Simplicidad de recuperacion ante fallos de Redis.
- El audit log es duradero y nunca se pierde.
