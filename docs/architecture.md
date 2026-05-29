# SecureGuard — Arquitectura del Sistema

## 1. Vision General

SecureGuard es una plataforma empresarial de agentes autonomos de seguridad que analiza repositorios GitHub de forma continua, identifica vulnerabilidades, y propone correcciones tecnicas detalladas mediante Pull Requests — sin realizar nunca ninguna accion automatica irreversible sobre el codigo base.

### Objetivos

- Detectar vulnerabilidades de seguridad (SAST, secretos expuestos, dependencias inseguras, DAST) en cada push o de forma programada.
- Proporcionar remediaciones tecnicas precisas y contextualizadas generadas por LLM, entregadas como PRs listos para revision humana.
- Garantizar trazabilidad completa: cada hallazgo, decision y accion queda registrada en audit log inmutable.
- Mantener la soberania del equipo de ingenieria: ningun merge ocurre sin aprobacion explicita de un humano.

### Principios de Diseno

| Principio | Descripcion |
|-----------|-------------|
| Human-in-the-loop | El merge SIEMPRE lo hace un humano. Los agentes solo crean PRs. |
| Minimo privilegio | GitHub App solo tiene permisos de lectura de codigo y escritura de PRs. |
| Contexto minimo al LLM | Maximo 100 lineas de codigo enviadas a Claude API por analisis. |
| Sandbox efimero | Todo analisis ocurre en contenedores Docker de un solo uso sin acceso a red. |
| Auditoria total | structlog append-only en PostgreSQL. Ninguna accion sin registro. |
| Enmascaramiento de secretos | Los valores de secretos detectados NUNCA se muestran completos en ningun output. |

### Casos de Uso Principales

1. Scan automatico al recibir webhook de push en GitHub.
2. Scan manual iniciado por un Security Analyst desde el Panel Web.
3. Scan programado (cron) sobre repositorios criticos.
4. Revision de hallazgos y aprobacion/rechazo de remediaciones propuestas.
5. Auditoria de todas las acciones del sistema por el rol Admin.

---

## 2. Modulos del Sistema

### 2.1 API Gateway / Backend (FastAPI + uvicorn)

**Proposito:** Punto de entrada unico para toda interaccion con el sistema, tanto desde el Panel Web como desde webhooks de GitHub.

**Responsabilidades:**
- Autenticacion JWT y control de acceso RBAC (Developer / Security Analyst / Admin).
- Validacion de payloads entrantes y enrutamiento a los servicios internos.
- Recepcion y verificacion de webhooks GitHub (firma HMAC-SHA256).
- Exposicion de endpoints REST `/api/v1/*` para el frontend.
- Coordinacion con el Orquestador via Celery para disparar workflows de analisis.

**Tecnologia:** FastAPI, uvicorn, Pydantic v2, python-jose, passlib.

**Interacciones:** Panel Web (HTTPS), Webhook Handler, Motor de Politicas, Servicio de Auditoria, Cola Celery.

---

### 2.2 Panel Web (React + TypeScript + Tailwind CSS)

**Proposito:** Interfaz grafica para que desarrolladores, analistas de seguridad y administradores interactuen con la plataforma.

**Responsabilidades:**
- Dashboard con metricas de seguridad (findings por severidad, tendencia temporal).
- Gestion de repositorios conectados (agregar, pausar, eliminar).
- Visualizacion de hallazgos con filtros por severidad, tipo, repositorio.
- Vista de Pull Requests propuestos con diff y justificacion LLM.
- Log de auditoria paginado con filtros avanzados.
- Configuracion de politicas, RBAC y notificaciones.

**Tecnologia:** React 18, TypeScript, Tailwind CSS, React Query, React Router v6.

**Interacciones:** API Backend (REST sobre HTTPS).

---

### 2.3 Servicio de Integracion GitHub (GitHub App + PyGitHub)

**Proposito:** Gestion de la autenticacion y operaciones con la API de GitHub mediante una GitHub App instalada en la organizacion.

**Responsabilidades:**
- Autenticacion como GitHub App (JWT firmado con clave privada RSA).
- Obtencion de installation tokens de corta duracion (1 hora).
- Clonacion segura de repositorios en sandboxes efimeros.
- Creacion de branches para correcciones (`fix/secureguard-{finding_id}`).
- Creacion de Pull Requests con descripcion tecnica detallada.
- NUNCA realiza merge de PRs bajo ninguna circunstancia.
- Listado de repositorios y metadatos de commits.

**Tecnologia:** PyGitHub, `cryptography`, `jwt`, `httpx`.

**Permisos de la GitHub App:**
- `contents: read` — lectura de codigo.
- `pull_requests: write` — crear PRs.
- `metadata: read` — informacion del repo.
- Sin permisos de administracion, delete, ni merge forzado.

**Interacciones:** GitHub API (saliente), Orquestador (recibe instrucciones), Servicio de PR.

---

### 2.4 Orquestador de Workflows (Celery + Redis)

**Proposito:** Coordinacion y secuenciacion de todos los agentes de analisis y remediacion para un scan dado.

**Responsabilidades:**
- Recibir solicitudes de scan (manual, webhook, cron) y crear el registro de escaneo en DB.
- Disparar agentes de analisis en paralelo (SAST, Secretos, Dependencias, DAST).
- Esperar resultados parciales y agregarlos en un conjunto consolidado de findings.
- Consultar al Motor de Politicas para cada finding antes de ordenar remediacion.
- Gestionar reintentos, timeouts y fallos de agentes individuales.
- Publicar el resumen final en Slack al completar el scan.

**Tecnologia:** Celery 5, Redis (broker + result backend), `chord` y `group` para paralelismo.

**Interacciones:** Todos los agentes (workers), Motor de Politicas, Servicio de Auditoria, PostgreSQL.

---

### 2.5 Workers de Analisis SAST (Semgrep, Bandit, ESLint Security, Gosec)

**Proposito:** Deteccion de vulnerabilidades en el codigo fuente mediante analisis estatico.

**Responsabilidades:**
- Ejecutar Semgrep con ruleset `p/security-audit` y reglas personalizadas.
- Ejecutar Bandit sobre codigo Python.
- Ejecutar ESLint con plugin `eslint-plugin-security` sobre JavaScript/TypeScript.
- Ejecutar Gosec sobre codigo Go.
- Normalizar resultados de todas las herramientas en el schema `Finding` unificado.
- Clasificar por severidad (CRITICAL, HIGH, MEDIUM, LOW) y tipo CWE.
- Extraer snippet de codigo afectado (maximo 20 lineas).

**Tecnologia:** Semgrep CLI, Bandit, ESLint, Gosec, `subprocess` con timeout estricto.

**Interacciones:** Sandbox Docker (ejecuta herramientas), Orquestador (retorna findings), PostgreSQL (persistir findings).

---

### 2.6 Worker de Secretos (Gitleaks, detect-secrets)

**Proposito:** Deteccion de secretos, credenciales, tokens y claves privadas hardcodeadas en el historial y codigo fuente.

**Responsabilidades:**
- Ejecutar Gitleaks sobre el historial completo de commits y archivos actuales.
- Ejecutar detect-secrets como validacion adicional.
- Enmascarar el valor detectado ANTES de cualquier almacenamiento o log (mostrar solo primeros 4 caracteres + `****`).
- Clasificar el tipo de secreto (AWS key, GitHub token, JWT, password, etc.).
- Nunca transmitir el valor completo del secreto a ningun sistema, incluyendo el LLM.

**Tecnologia:** Gitleaks, detect-secrets, regex personalizados, `hashlib` para fingerprinting.

**Interacciones:** Sandbox Docker, Orquestador, PostgreSQL (solo valor enmascarado).

---

### 2.7 Worker de Dependencias (OSV Scanner, npm audit, pip-audit)

**Proposito:** Identificacion de dependencias con vulnerabilidades conocidas (CVEs) en multiples ecosistemas.

**Responsabilidades:**
- Ejecutar OSV Scanner contra `requirements.txt`, `package.json`, `go.mod`, `Cargo.toml`, etc.
- Ejecutar `npm audit` para proyectos Node.js.
- Ejecutar `pip-audit` para proyectos Python.
- Cruzar resultados con la base de datos OSV (Google Open Source Vulnerabilities).
- Proveer la version de fix recomendada para cada dependencia vulnerable.
- Calcular CVSS score y priorizar por impacto.

**Tecnologia:** OSV Scanner, npm audit, pip-audit, `packaging` (Python).

**Interacciones:** Sandbox Docker, Internet (OSV API para consulta), Orquestador, PostgreSQL.

---

### 2.8 Worker DAST (OWASP ZAP modo pasivo — sin ataques activos)

**Proposito:** Analisis dinamico de seguridad en modo completamente pasivo: solo observa trafico y analiza respuestas, sin enviar payloads de ataque.

**Responsabilidades:**
- Verificar que la URL objetivo este en la allowlist aprobada antes de cualquier accion.
- Ejecutar ZAP en modo `passive-scan` unicamente (spider + passive rules, sin active scan).
- Detectar headers de seguridad faltantes (CSP, HSTS, X-Frame-Options, etc.).
- Identificar cookies sin atributos Secure/HttpOnly/SameSite.
- Detectar informacion sensible expuesta en respuestas HTTP.
- NUNCA ejecutar escaneo activo, fuzzing, ni inyeccion de payloads.

**Tecnologia:** OWASP ZAP 2.x daemon, `python-owasp-zap-v2.4`, Docker.

**Restricciones tecnicas:** El contenedor ZAP no tiene acceso a la red interna; solo puede alcanzar la URL objetivo autorizada.

**Interacciones:** URL objetivo (HTTP/HTTPS externo autorizado), Orquestador, PostgreSQL.

---

### 2.9 Motor LLM (Claude API — claude-sonnet-4-6)

**Proposito:** Razonamiento avanzado sobre hallazgos de seguridad y generacion de correcciones tecnicas precisas y contextualizadas.

**Responsabilidades:**
- Recibir el contexto minimo necesario de un finding (tipo, severidad, CWE, snippet <= 100 lineas).
- Generar un analisis explicativo del riesgo de seguridad.
- Proponer un diff concreto y aplicable como correccion.
- Generar la descripcion del Pull Request (titulo, cuerpo, referencias OWASP/CWE).
- Responder en formato JSON estructurado para procesamiento automatico.

**Modelo:** `claude-sonnet-4-6` (Anthropic API).

**Restricciones:**
- Maximo 100 lineas de codigo fuente por llamada.
- Sin acceso a sistemas internos; solo recibe texto via API.
- Prompt incluye instruccion explicita: "Solo propone cambios. No puedes ejecutar, desplegar ni hacer merge de codigo."
- Prompt caching habilitado para system prompt estatico (reduccion de costos).

**Interacciones:** Agente de Remediacion (unico consumidor), Anthropic API (saliente).

---

### 2.10 Motor de Politicas / Gobernanza

**Proposito:** Capa de decision que evalua si cada accion propuesta por un agente esta permitida segun las politicas configuradas por la organizacion.

**Responsabilidades:**
- Evaluar politicas de remediacion automatica (por severidad, tipo, repositorio, rama).
- Decidir: ALLOW (proceder), REQUIRE_APPROVAL (esperar aprobacion humana), BLOCK (no actuar).
- Verificar que el repositorio objetivo esta en la allowlist de repos autorizados.
- Verificar que la rama destino del PR cumple las reglas de nomenclatura.
- Bloquear cualquier intento de merge automatico (regla inmutable).
- Registrar cada decision de politica en el audit log.

**Tecnologia:** Python puro, OPA (Open Policy Agent) opcional para politicas avanzadas, PostgreSQL para configuracion de politicas.

**Interacciones:** Orquestador (consulta decisiones), Agente de Remediacion, Agente de Pruebas, Servicio de Auditoria.

---

### 2.11 Servicio de PR (creacion de Pull Requests — nunca merge)

**Proposito:** Creacion estructurada y estandarizada de Pull Requests en GitHub con toda la informacion necesaria para la revision humana.

**Responsabilidades:**
- Crear branch de correccion con nombre `fix/secureguard-{finding_id}`.
- Aplicar el diff generado por el LLM al branch.
- Crear el PR con: titulo descriptivo, cuerpo con analisis de riesgo, diff anotado, referencias CWE/OWASP, instrucciones de revision, y etiqueta `secureguard`.
- Asignar reviewers configurados automaticamente.
- Verificar que la API de GitHub confirmo la creacion del PR antes de notificar.
- NUNCA llamar al endpoint de merge de la API de GitHub.

**Restriccion de codigo:** El metodo `merge_pull_request()` no existe en `GitHubService`. Cualquier intento de llamarlo lanza `MergeNotAllowed` exception.

**Interacciones:** GitHub App API, Agente de Remediacion, Servicio Slack.

---

### 2.12 Servicio Slack (slack-sdk)

**Proposito:** Notificaciones en tiempo real a canales de Slack configurados para mantener al equipo informado.

**Responsabilidades:**
- Notificar inicio y fin de scans con resumen de resultados.
- Alertas inmediatas para findings CRITICAL.
- Notificar creacion de PRs con link directo para revision.
- Alertar cuando un finding CRITICAL requiere aprobacion humana para proceder.
- Enviar resumen diario/semanal de postura de seguridad (opcional, configurable).

**Tecnologia:** `slack-sdk` (Python), Slack Bot API.

**Restriccion:** Solo saliente. Nunca recibe comandos de vuelta que ejecuten acciones automaticas.

**Interacciones:** Slack API (saliente), Orquestador, Agente de Reporte.

---

### 2.13 Base de Datos (PostgreSQL + SQLAlchemy async)

**Proposito:** Persistencia principal del sistema: repositorios, scans, findings, remediaciones, PRs, politicas y audit log.

**Tablas principales:**
- `repositories` — repos conectados y configuracion.
- `scans` — cada ejecucion de analisis (estado, timestamps, metricas).
- `findings` — hallazgos individuales (tipo, severidad, CWE, archivo, linea, snippet enmascarado).
- `remediations` — propuestas de correccion asociadas a findings.
- `pull_requests` — PRs creados (numero, URL, estado, merged_by = NULL siempre desde SecureGuard).
- `audit_logs` — log append-only de toda accion del sistema.
- `policies` — configuracion de politicas de gobernanza.
- `users` y `roles` — RBAC.

**Tecnologia:** PostgreSQL 15, SQLAlchemy 2 async, Alembic para migraciones.

**Interacciones:** Todos los modulos internos. Sin acceso externo directo.

---

### 2.14 Cola + Cache (Redis)

**Proposito:** Broker de mensajes para Celery y cache de datos de corta duracion.

**Responsabilidades:**
- Broker de colas Celery (queues: orchestrator, sast, secrets, dependencies, dast, remediation, testing, reporting).
- Result backend de Celery para seguimiento de estado de tareas.
- Cache de tokens de installation de GitHub App (TTL: 55 minutos).
- Rate limiting de llamadas a APIs externas.
- Semaforos distribuidos para evitar scans concurrentes del mismo repo.

**Tecnologia:** Redis 7, `redis-py`, Celery 5.

**Interacciones:** Todos los workers Celery, API Backend.

---

### 2.15 Gestor de Secretos (HashiCorp Vault / AWS Secrets Manager / env vars)

**Proposito:** Almacenamiento y acceso seguro a credenciales del sistema (claves privadas, tokens de API, passwords de DB).

**Secretos gestionados:**
- Clave privada RSA de GitHub App (nunca en imagen Docker).
- Webhook secret de GitHub.
- Anthropic API key.
- Slack Bot token.
- Database connection string.
- Claves de encriptacion para datos sensibles.

**Tecnologia:** HashiCorp Vault (preferido en produccion), AWS Secrets Manager (alternativa cloud), variables de entorno (desarrollo local).

**Restriccion:** Los secretos se inyectan en memoria al inicio del proceso. Nunca se escriben en disco ni aparecen en logs.

**Interacciones:** API Backend (lectura al arranque), Workers (lectura al arranque).

---

### 2.16 Almacenamiento de Evidencias (S3 compatible)

**Proposito:** Archivado de reportes completos de escaneo y evidencias para auditoria y cumplimiento.

**Contenido almacenado:**
- Reportes JSON completos de cada scan (Semgrep, Bandit, Gitleaks output normalizado).
- Evidencias de findings con contexto ampliado (para auditoria, no para LLM).
- Historico de diffs aplicados en PRs.

**Tecnologia:** AWS S3 / MinIO (self-hosted), `boto3`, encriptacion SSE-S3 o SSE-KMS.

**Restriccion:** Acceso de escritura solo desde workers. Acceso de lectura solo para Admin via API Backend.

**Interacciones:** Workers de analisis (escritura), API Backend (lectura autorizada).

---

### 2.17 Sistema de Auditoria (structlog + DB append-only)

**Proposito:** Registro inmutable y estructurado de toda accion del sistema para trazabilidad y cumplimiento normativo.

**Eventos auditados:**
- Cada scan iniciado, pausado, completado o fallido.
- Cada finding creado, modificado de estado, aprobado o rechazado.
- Cada decision del Motor de Politicas (ALLOW/REQUIRE_APPROVAL/BLOCK).
- Cada llamada a Claude API (sin incluir el codigo enviado, solo metadata).
- Cada PR creado (nunca se registra "merge" porque SecureGuard nunca hace merge).
- Cada login, cambio de rol, y modificacion de politica.

**Propiedades del log:**
- Append-only: no UPDATE ni DELETE sobre `audit_logs`.
- Campos: `event_id`, `timestamp`, `actor`, `action`, `resource_type`, `resource_id`, `metadata_json`, `ip_address`.
- Retencion configurable (default: 90 dias en DB, 1 ano en S3).

**Tecnologia:** structlog, PostgreSQL `audit_logs` table con trigger que rechaza UPDATE/DELETE.

**Interacciones:** Todos los modulos del sistema (escritura), API Backend (lectura para Admin).

---

### 2.18 Sandbox de Ejecucion (contenedores Docker efimeros)

**Proposito:** Entorno aislado y desechable donde se ejecutan todas las herramientas de analisis sobre el codigo clonado.

**Caracteristicas:**
- Contenedor Docker creado de cero por cada scan; destruido al finalizar.
- Imagen base minima con herramientas de analisis pre-instaladas.
- Sin acceso a red (excepto DAST worker que tiene acceso restringido a URL objetivo).
- Filesystem read-only excepto directorio temporal de trabajo.
- Sin acceso a secrets del sistema host.
- Limites de CPU y memoria configurados (evitar resource exhaustion).
- Timeout maximo de 15 minutos por scan.

**Tecnologia:** Docker SDK para Python (`docker`), imagen custom `secureguard-analyzer:latest`.

**Interacciones:** Workers de analisis (crean y destruyen contenedores), Codigo del repositorio (clonado dentro).

---

## 3. Diagrama de Arquitectura del Sistema

```mermaid
flowchart TD
    subgraph USER["Usuarios / Equipos"]
        DEV[Developer]
        SEC[Security Analyst]
        ADMIN[Admin]
    end

    subgraph FRONTEND["Panel Web (React/TS)"]
        DASH[Dashboard]
        REPOS[Repositorios]
        FINDINGS[Hallazgos]
        PRS[Pull Requests]
        AUDIT_UI[Auditoria]
        SETTINGS[Configuracion]
    end

    subgraph BACKEND["Backend (FastAPI)"]
        API[API Gateway /api/v1]
        WEBHOOK[Webhook Handler]
        AUTH[Auth + RBAC]
        POLICY[Motor de Politicas]
        AUDIT_SVC[Servicio Auditoria]
    end

    subgraph QUEUE["Cola de Tareas (Celery + Redis)"]
        ORCH_Q[Queue: orchestrator]
        SAST_Q[Queue: sast]
        SEC_Q[Queue: secrets]
        DEP_Q[Queue: dependencies]
        DAST_Q[Queue: dast]
        REM_Q[Queue: remediation]
        TEST_Q[Queue: testing]
        REP_Q[Queue: reporting]
    end

    subgraph AGENTS["Agentes Autonomos"]
        ORCH[Orquestador]
        SAST[Agente SAST]
        SECRETS[Agente Secretos]
        DEPS[Agente Dependencias]
        DAST[Agente DAST]
        REMED[Agente Remediacion]
        TEST[Agente Pruebas]
        REPORT[Agente Reporte]
        GOV[Agente Gobernanza]
    end

    subgraph TOOLS["Herramientas de Analisis"]
        SEMGREP[Semgrep]
        BANDIT[Bandit]
        ESLINT[ESLint Security]
        GITLEAKS[Gitleaks]
        OSV[OSV Scanner]
        ZAP[OWASP ZAP passive]
    end

    subgraph INTEGRATIONS["Integraciones Externas"]
        GITHUB[GitHub App API]
        LLM[Claude API]
        SLACK[Slack Bot API]
        VAULT[Secrets Manager]
    end

    subgraph DATA["Persistencia"]
        PG[(PostgreSQL)]
        REDIS[(Redis)]
        S3[(S3 Evidencias)]
    end

    subgraph SANDBOX["Sandbox Aislado"]
        DOCKER[Docker Container efimero]
        REPO[Repo clonado]
    end

    USER -->|HTTPS| FRONTEND
    FRONTEND -->|REST /api/v1| API
    GITHUB -->|Webhook| WEBHOOK
    API --> AUTH --> POLICY
    API --> QUEUE
    WEBHOOK --> QUEUE
    QUEUE --> AGENTS
    ORCH --> SAST_Q & SEC_Q & DEP_Q & DAST_Q
    SAST --> SANDBOX --> TOOLS
    SECRETS --> SANDBOX
    DEPS --> SANDBOX
    DAST -->|solo URLs autorizadas| ZAP
    REMED --> LLM
    REMED -->|crea branch + PR, NUNCA merge| GITHUB
    REPORT --> SLACK
    GOV --> POLICY
    AGENTS --> PG & REDIS & S3
    AGENTS --> AUDIT_SVC --> PG
    BACKEND --> VAULT
```

---

## 4. Diagrama de Secuencia — Flujo Completo Scan a PR

```mermaid
sequenceDiagram
    actor Human as Engineer
    participant API as FastAPI Backend
    participant ORCH as Orquestador
    participant SAST as Agente SAST
    participant SEC as Agente Secretos
    participant DEP as Agente Deps
    participant GOV as Agente Gobernanza
    participant REM as Agente Remediacion
    participant TEST as Agente Pruebas
    participant LLM as Claude API
    participant GH as GitHub App
    participant SLACK as Slack

    Human->>API: POST /api/v1/repositories/{id}/scan
    API->>API: Validar RBAC + allowlist
    API->>ORCH: Enqueue run_full_scan(scan_id)
    ORCH->>GH: Clonar repo en sandbox efimero
    GH-->>ORCH: Repo clonado (branch, commit SHA)

    par Analisis paralelo
        ORCH->>SAST: run_sast_scan(scan_id, repo_path)
        ORCH->>SEC: run_secrets_scan(scan_id, repo_path)
        ORCH->>DEP: run_dependencies_scan(scan_id, repo_path)
    end

    SAST-->>ORCH: Findings SAST (severidad, CWE, snippet)
    SEC-->>ORCH: Secrets detectados (valor ENMASCARADO)
    DEP-->>ORCH: Deps vulnerables (CVE, version fix)

    ORCH->>ORCH: Agregar + clasificar findings
    ORCH->>GOV: Evaluar cada finding para remediacion

    loop Por cada finding aprobado
        GOV-->>ORCH: ALLOW/REQUIRE_APPROVAL/BLOCK
        alt Risk CRITICAL requiere aprobacion humana
            ORCH->>SLACK: Alerta CRITICA — requiere revision humana
            Human->>API: POST /findings/{id}/approve-remediation
        end
        ORCH->>REM: run_remediation(finding_id)
        REM->>LLM: Analizar finding (contexto minimo menos de 100 lineas)
        LLM-->>REM: Analisis + diff propuesto
        REM->>GH: Crear branch fix/secureguard-{finding_id}
        REM->>GH: Aplicar diff + push
        REM->>TEST: run_retest(remediation_task_id)
        TEST-->>REM: Retest PASS/FAIL
        alt Retest PASS
            REM->>GH: Crear Pull Request (NUNCA merge)
            GH-->>REM: PR creado
            REM->>SLACK: Notificar PR creado — revision humana requerida
        end
    end

    ORCH->>SLACK: Resumen final del scan
    Note over Human,GH: EL MERGE SIEMPRE LO HACE UN HUMANO EN GITHUB
```

---

## 5. Interaccion entre Agentes

```mermaid
flowchart LR
    subgraph CORE["Control"]
        ORCH[Orquestador]
        GOV[Gobernanza]
    end

    subgraph ANALYSIS["Fase: Analisis"]
        SAST[SAST Agent]
        SECRETS[Secrets Agent]
        DEPS[Dependencies Agent]
        DAST[DAST Agent]
    end

    subgraph REMEDIATION["Fase: Remediacion"]
        REMED[Remediation Agent]
        TEST[Testing Agent]
    end

    subgraph OUTPUT["Fase: Salida"]
        REPORT[Reporting Agent]
    end

    ORCH -->|dispatch| SAST & SECRETS & DEPS & DAST
    SAST & SECRETS & DEPS & DAST -->|findings| ORCH
    ORCH -->|evaluar accion| GOV
    GOV -->|ALLOW/BLOCK| ORCH
    ORCH -->|finding aprobado| REMED
    REMED -->|solicitar retest| TEST
    TEST -->|resultado| REMED
    REMED -->|PR creado| REPORT
    ORCH -->|scan completado| REPORT
    REPORT -->|Slack + DB| OUTPUT

    GOV -.->|verifica permisos| REMED
    GOV -.->|verifica permisos| TEST
    GOV -.->|NUNCA permite| MERGE[Merge automatico - BLOQUEADO]
```

---

## 6. Zonas de Seguridad y Fronteras

### Zona 1 — Externa (internet)

- GitHub.com: webhooks entrantes (verificados con HMAC-SHA256), API calls salientes (autenticados con installation token).
- Anthropic API: solo saliente, contexto de codigo limitado a 100 lineas, sin datos de produccion.
- Slack API: solo saliente, notificaciones de texto, sin codigo fuente completo.

### Zona 2 — DMZ / API

- FastAPI backend expuesto en puerto 443 con TLS 1.3.
- nginx como reverse proxy y terminador TLS.
- Rate limiting por IP y por usuario.
- Validacion de firma en todos los webhooks GitHub.

### Zona 3 — Interna / Workers

- Workers Celery sin ninguna exposicion publica.
- Sandbox Docker completamente aislado de la red interna.
- Redis y PostgreSQL accesibles solo desde la red interna del cluster.
- Comunicacion entre servicios via variables de entorno inyectadas, no hardcodeadas.

### Zona 4 — Datos Sensibles

- Vault / Secrets Manager: unica fuente de credenciales del sistema.
- Clave privada RSA de GitHub App: nunca incluida en imagen Docker, inyectada como secreto en runtime.
- PostgreSQL: credenciales encriptadas, conexion via SSL obligatorio.
- S3: encriptacion en reposo (SSE-KMS), acceso via IAM roles.

### Lo que los Agentes NUNCA pueden hacer

| Accion prohibida | Enforcement tecnico |
|-----------------|---------------------|
| Hacer merge de PRs | `MergeNotAllowed` exception; metodo ausente en `GitHubService` |
| Borrar repositorios | Permiso `delete` no incluido en GitHub App |
| Exfiltrar codigo completo | Limite de 100 lineas por llamada al LLM; no hay endpoint de exportacion |
| Mostrar secretos completos | `mask_secret()` aplicado en toda salida antes de persistir o loguear |
| Ejecutar codigo del repo | Sandbox read-only; sin shell interactivo; sin permisos de ejecucion |
| Modificar codigo sin branch | `GitHubService.push_changes()` require `branch_name` no nulo |
| Escanear URLs no autorizadas | DAST verifica allowlist antes de iniciar ZAP |
| Escalar privilegios | RBAC enforced en cada endpoint; sin sudo en contenedores |

---

## 7. Flujo de Decision para Remediacion

```mermaid
flowchart TD
    F[Finding detectado] --> SEV{Severidad}

    SEV -->|CRITICAL| C1[Crear finding en DB]
    C1 --> C2[Alerta Slack inmediata]
    C2 --> C3{Cambio menor a 10 lineas y menos de 2 archivos?}
    C3 -->|No| C4[Solo recomendacion sin PR automatico]
    C3 -->|Si| C5[Requiere aprobacion humana explicita antes de PR]

    SEV -->|HIGH| H1[Crear finding]
    H1 --> H2{Cambio acotado menos de 10 lineas?}
    H2 -->|Si| H3[Proponer PR automatico]
    H2 -->|No| H4[Solo recomendacion]

    SEV -->|MEDIUM/LOW| ML1[Crear finding]
    ML1 --> ML2[PR automatico si gobernanza aprueba]

    SEV -->|SECRET| S1[Finding CRITICAL]
    S1 --> S2[Enmascarar valor ENTERAMENTE]
    S2 --> S3[PR para remover de codigo]
    S3 --> S4[Recomendar rotacion NUNCA rotar automaticamente]

    H3 & ML2 & C5 --> PR[Crear branch + PR]
    PR --> RT[Retest automatico]
    RT --> HUMAN[MERGE SIEMPRE POR HUMANO]
```

---

## 8. Stack Tecnologico Completo

| Capa | Tecnologia | Version recomendada |
|------|-----------|---------------------|
| Backend API | FastAPI + uvicorn | FastAPI 0.111, Python 3.12 |
| Frontend | React + TypeScript + Tailwind | React 18, TS 5.x |
| Task Queue | Celery + Redis | Celery 5.3, Redis 7.2 |
| Base de datos | PostgreSQL + SQLAlchemy async | PostgreSQL 15, SQLAlchemy 2.0 |
| ORM migrations | Alembic | 1.13 |
| GitHub integration | PyGitHub + JWT | PyGitHub 2.x |
| LLM | Anthropic Claude API | claude-sonnet-4-6 |
| SAST | Semgrep, Bandit, ESLint Security, Gosec | Semgrep 1.x |
| Secrets scan | Gitleaks, detect-secrets | Gitleaks 8.x |
| Dependency scan | OSV Scanner, pip-audit, npm audit | OSV Scanner 1.x |
| DAST | OWASP ZAP (modo pasivo) | ZAP 2.14 |
| Secrets Manager | HashiCorp Vault / AWS Secrets Manager | Vault 1.16 |
| Containerizacion | Docker + Docker Compose | Docker 25 |
| Reverse proxy | nginx | 1.25 |
| Logging estructurado | structlog | 24.x |
| Notificaciones | slack-sdk | 3.x |
| Almacenamiento objetos | AWS S3 / MinIO | boto3 1.34 |
| Autenticacion | JWT (python-jose) + bcrypt | — |

---

## 9. Consideraciones de Escalabilidad y Disponibilidad

- **Workers horizontales:** Los workers Celery son stateless y escalan horizontalmente. Se puede aumentar el numero de replicas por queue segun carga.
- **Database connection pooling:** SQLAlchemy async con `asyncpg` y pool de conexiones configurado.
- **Redis Cluster:** En produccion, Redis en modo cluster o con Sentinel para alta disponibilidad.
- **PostgreSQL read replicas:** Queries de lectura (audit log, dashboard) pueden dirigirse a replicas.
- **Rate limiting hacia APIs externas:** Backoff exponencial en llamadas a GitHub API y Anthropic API para respetar rate limits.
- **Circuit breaker:** Si la Anthropic API no responde, el Agente de Remediacion falla gracefully y el finding queda en estado `PENDING_LLM` para reintento posterior.
- **Timeouts estrictos:** Cada scan tiene timeout de 15 minutos. Cada llamada al LLM tiene timeout de 30 segundos.
