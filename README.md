# SecureGuard

[![CI Status](https://img.shields.io/github/actions/workflow/status/farmatodo/secureguard/ci.yml?branch=main&label=CI)](https://github.com/farmatodo/secureguard/actions)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Docker](https://img.shields.io/badge/docker-compose%20v2-2496ED)](https://docs.docker.com/compose/)

> Plataforma empresarial de agentes autonomos para analisis de seguridad de repositorios GitHub

---

## Que es SecureGuard

SecureGuard es una plataforma de seguridad basada en agentes autonomos disenada para analizar repositorios GitHub de forma continua y proactiva. Integra herramientas lideres del sector —Semgrep, Bandit, Gitleaks, OSV Scanner y OWASP ZAP— orquestadas por un motor de decision gobernado por politicas y potenciado por la API de Claude (claude-sonnet-4-6) para generar remediaciones tecnicas de alta calidad.

El problema central que resuelve SecureGuard es la brecha entre la deteccion y la correccion: los equipos de seguridad identifican vulnerabilidades pero los desarrolladores carecen del contexto necesario para remediarlas rapido. SecureGuard cierra esa brecha generando Pull Requests automaticos con una descripcion tecnica completa, codigo corregido, referencias a CVE y justificacion de los cambios, todo listo para revision humana. Ningun cambio llega a produccion sin aprobacion explicita: el merge es siempre decision de un humano.

Los beneficios principales incluyen: reduccion del tiempo medio de remediacion (MTTR) de semanas a horas, trazabilidad completa de cada hallazgo mediante audit log inmutable, cumplimiento continuo con frameworks como SOC2, ISO27001 y PCI-DSS, y aislamiento total de la ejecucion de herramientas mediante sandboxes Docker efimeros que se destruyen al concluir cada analisis.

---

## Caracteristicas principales

### Analisis Estatico (SAST)
- [SAST] Semgrep con reglas OWASP, CWE y reglas personalizadas por lenguaje
- [SAST] Bandit para Python: deteccion de inyecciones, uso inseguro de criptografia y credenciales hardcodeadas
- [SAST] ESLint Security Plugin para JavaScript y TypeScript: eval, prototipo contaminado, XSS

### Deteccion de Secretos
- [SECRETS] Gitleaks con mas de 150 patrones predefinidos: AWS keys, tokens GitHub, credenciales de bases de datos, claves privadas PEM
- [SECRETS] Mascarado automatico antes de cualquier log o notificacion (formato: abc****xyz)
- [SECRETS] Escaneo de historial git completo, no solo el commit mas reciente

### Analisis de Dependencias (SCA)
- [SCA] OSV Scanner contra la base de datos de vulnerabilidades abierta de Google
- [SCA] npm audit para proyectos Node.js con reporte de CVSS
- [SCA] pip-audit para proyectos Python con mapeo a PyPI Advisory Database

### Pruebas Dinamicas Pasivas (DAST)
- [DAST] OWASP ZAP en modo pasivo (nunca activo) solo contra URLs de staging/dev
- [DAST] Alertas de XSS reflectido, cabeceras de seguridad ausentes, cookies sin Secure/HttpOnly
- [DAST] Proteccion de allowlist: imposible apuntar a dominios de produccion

### Remediacion Inteligente
- [AI] Remediacion automatica con Claude API (claude-sonnet-4-6) con prompt engineering especializado
- [AI] Pull Requests automaticos con titulo descriptivo, cuerpo tecnico, diff explicado y referencias
- [AI] Contexto minimo enviado al LLM: maximo 100 lineas del archivo afectado
- [HUMAN] Merge SIEMPRE por decision humana — los agentes nunca ejecutan git merge

### Gobernanza y Notificaciones
- [SLACK] Notificaciones Slack con Block Kit templates diferenciados por severidad (CRITICAL/HIGH/MEDIUM/LOW)
- [RBAC] Control de acceso basado en roles: Admin, Analyst, Developer, Viewer
- [AUDIT] Audit log inmutable append-only con hash de integridad SHA-256
- [POLICY] Motor de politicas configurable: umbrales de severidad, auto-PR, retest obligatorio

### Infraestructura
- [DOCKER] Sandboxes Docker efimeros por analisis: creados al iniciar, destruidos al terminar
- [DOCKER] Imagen sin privilegios de root, usuario dedicado con UID 1000
- [API] REST API completa con autenticacion JWT y documentacion Swagger/OpenAPI
- [WEBHOOK] Procesamiento de webhooks GitHub con verificacion de firma HMAC-SHA256

---

## Arquitectura

SecureGuard sigue una arquitectura de microservicios orquestada por un motor de agentes. El backend en FastAPI recibe webhooks de GitHub, los encola en Redis y despacha trabajos a los agentes especializados. Cada agente opera en su propio sandbox Docker efimero y reporta resultados a PostgreSQL. El motor de decision evalua los hallazgos contra las politicas configuradas y decide si generar una remediacion. El frontend en React proporciona el dashboard de supervision.

Para una descripcion completa del diseno, flujos de datos y diagramas de arquitectura, consulta [docs/architecture.md](docs/architecture.md).

---

## Los 9 Agentes

| Agente | Rol | Herramientas | Salida |
|--------|-----|--------------|--------|
| **OrchestratorAgent** | Coordina el flujo completo de analisis | Redis, PostgreSQL, Docker SDK | Plan de ejecucion, estado del pipeline |
| **SASTAgent** | Analisis estatico de codigo fuente | Semgrep, Bandit, ESLint Security | Lista de findings con CWE, severidad y snippet |
| **SecretScannerAgent** | Deteccion de secretos y credenciales | Gitleaks | Findings con secreto enmascarado, ubicacion exacta |
| **DependencyAgent** | Analisis de vulnerabilidades en dependencias | OSV Scanner, npm audit, pip-audit | Lista de CVEs con CVSS y version con fix |
| **DASTAgent** | Pruebas dinamicas pasivas | OWASP ZAP (modo pasivo) | Alertas ZAP con URL, parametro afectado y descripcion |
| **GovernanceAgent** | Evalua hallazgos contra politicas | Motor de politicas, PostgreSQL | Decision: auto-PR / requiere aprobacion / ignorar |
| **RemediationAgent** | Genera codigo de remediacion | Claude API (claude-sonnet-4-6) | Parche de codigo con explicacion tecnica |
| **PRAgent** | Crea Pull Requests en GitHub | GitHub REST API, PyGithub | URL del PR con branch, titulo y cuerpo generados |
| **NotificationAgent** | Envia alertas y reportes | Slack Web API, Block Kit | Mensaje Slack formateado por severidad |

---

## Inicio Rapido

### Prerequisitos

Antes de comenzar, asegurate de tener disponible:

- **Docker Engine 24+** y **Docker Compose v2** (`docker compose version`)
- **Cuenta de GitHub** con permisos para crear GitHub Apps (personal o de organizacion)
- **API Key de Anthropic** con acceso al modelo `claude-sonnet-4-6`
- **Bot de Slack** creado en api.slack.com (opcional, necesario para notificaciones)
- **GNU Make** para ejecutar los comandos del Makefile (viene con macOS/Linux)

### 1. Clonar el repositorio

```bash
git clone https://github.com/farmatodo/secureguard.git
cd secureguard
```

### 2. Configurar GitHub App

SecureGuard requiere una GitHub App (no un Personal Access Token) para interactuar con repositorios de forma segura y auditada.

**Paso 1: Crear la App**

1. Navega a [github.com/settings/apps/new](https://github.com/settings/apps/new)
   - Para una organizacion: `github.com/organizations/TU_ORG/settings/apps/new`
2. Nombre de la App: `SecureGuard` (debe ser unico en GitHub)
3. Homepage URL: `https://tu-dominio.com` (puede ser un placeholder)
4. Webhook URL: `https://tu-dominio.com/api/v1/webhooks/github`
5. Webhook Secret: genera una cadena aleatoria segura y guardala

**Paso 2: Configurar permisos de repositorio**

Navega a la seccion "Repository permissions" y configura:

| Permiso | Nivel requerido | Razon |
|---------|-----------------|-------|
| Contents | Read | Clonar repositorios para analisis |
| Issues | Write | Crear issues para hallazgos criticos |
| Pull requests | Write | Crear PRs de remediacion |
| Metadata | Read | Listar repositorios instalados |

**Paso 3: Configurar permisos de organizacion**

| Permiso | Nivel requerido | Razon |
|---------|-----------------|-------|
| Members | Read | Verificar roles para RBAC |

**Paso 4: Suscribir eventos**

En la seccion "Subscribe to events", activa:
- `Push` — para escanear nuevos commits
- `Pull request` — para escanear PRs entrantes
- `Installation` — para detectar nuevas instalaciones

**Paso 5: Instalar y obtener credenciales**

1. Guarda la App. Toma nota del **App ID** (numero entero en la pagina de la App).
2. En la seccion "Private keys", haz clic en **"Generate a private key"**. Se descargara un archivo `.pem`.
3. Haz clic en **"Install App"** y selecciona los repositorios que deseas proteger.

### 3. Configurar variables de entorno

```bash
cp backend/.env.example backend/.env
```

Edita `backend/.env` con tus valores reales:

| Variable | Descripcion | Ejemplo |
|----------|-------------|---------|
| `DATABASE_URL` | URL de conexion PostgreSQL | `postgresql+asyncpg://sg:pass@db:5432/secureguard` |
| `REDIS_URL` | URL de conexion Redis | `redis://redis:6379/0` |
| `SECRET_KEY` | Clave para firmar JWTs (min 32 chars) | `openssl rand -hex 32` |
| `GITHUB_APP_ID` | ID numerico de tu GitHub App | `123456` |
| `GITHUB_APP_PRIVATE_KEY_PATH` | Ruta al archivo .pem dentro del contenedor | `/app/secrets/github-app.pem` |
| `GITHUB_WEBHOOK_SECRET` | Secret configurado en la App | `mi-webhook-secret-seguro` |
| `ANTHROPIC_API_KEY` | API Key de Anthropic | `sk-ant-api03-...` |
| `SLACK_BOT_TOKEN` | Token del bot de Slack (opcional) | `xoxb-...` |
| `SLACK_CHANNEL_ID` | ID del canal de notificaciones | `C1234567890` |
| `ALLOWED_REPOSITORIES` | Allowlist de repos (CSV) | `org/repo1,org/repo2` |

### 4. Copiar la private key

La private key del GitHub App NUNCA debe estar dentro de la imagen Docker. Se monta como volumen:

```bash
mkdir -p backend/secrets
cp ~/Downloads/secureguard.*.private-key.pem backend/secrets/github-app.pem
chmod 600 backend/secrets/github-app.pem
```

Verifica que `backend/secrets/` este en `.gitignore`:

```bash
grep "secrets/" .gitignore   # debe aparecer en la salida
```

### 5. Levantar con Docker Compose

**Para desarrollo** (hot-reload, logs detallados, puertos expuestos):

```bash
make dev
```

**Para produccion** (imagenes optimizadas, sin puertos de debug, Nginx incluido):

```bash
make prod
```

Verifica que los contenedores esten corriendo:

```bash
docker compose ps
```

Deberias ver: `backend`, `frontend`, `db`, `redis`, `nginx` (en prod) o `traefik` (segun configuracion).

### 6. Migraciones de base de datos

En el primer despliegue y despues de cada actualizacion que incluya cambios de schema:

```bash
make migrate
```

Internamente ejecuta `alembic upgrade head` dentro del contenedor del backend.

Para ver el estado actual de las migraciones:

```bash
docker compose exec backend alembic current
```

### 7. Acceder al dashboard

| Ambiente | URL |
|----------|-----|
| Produccion | `http://localhost` (o tu dominio con HTTPS) |
| Desarrollo | `http://localhost:3000` |
| API Docs (Swagger) | `http://localhost:8000/docs` |
| API Docs (ReDoc) | `http://localhost:8000/redoc` |

El primer usuario administrador se crea con:

```bash
make create-admin EMAIL=admin@tuempresa.com PASSWORD=tu-password-seguro
```

---

## Configuracion

### Lista de repositorios permitidos (Allowlist)

La allowlist es una medida de seguridad critica que impide que SecureGuard analice repositorios no autorizados, incluso si la GitHub App se instala accidentalmente en ellos.

Configura `ALLOWED_REPOSITORIES` en `backend/.env`:

```env
# Un repositorio
ALLOWED_REPOSITORIES=miorg/mi-repositorio

# Multiples repositorios (separados por coma)
ALLOWED_REPOSITORIES=miorg/backend,miorg/frontend,miorg/infra

# Organizacion completa (usa prefijo org:)
ALLOWED_REPOSITORIES=org:miorganizacion
```

Si `ALLOWED_REPOSITORIES` esta vacio, SecureGuard rechazara TODOS los webhooks con un error 403 y un log de advertencia.

### Politicas de decision

Las politicas controlan que ocurre cuando se detecta un hallazgo segun su severidad:

| Severidad | CVSS | Auto-PR generado | Requiere aprobacion humana | Notifica Slack |
|-----------|------|------------------|---------------------------|----------------|
| CRITICAL | 9.0-10.0 | Si | Si (obligatorio) | Si — canal `#security-critical` |
| HIGH | 7.0-8.9 | Si | Si (obligatorio) | Si — canal `#security-alerts` |
| MEDIUM | 4.0-6.9 | Si | Si (recomendado) | Si — canal `#security-alerts` |
| LOW | 0.1-3.9 | Opcional | No | Opcional |
| INFO | 0.0 | No | No | No |

Las politicas se configuran en `backend/config/policies.yaml` y se pueden sobreescribir por repositorio desde el dashboard.

### Integracion Slack

**Paso 1: Crear el Slack Bot**

1. Ve a [api.slack.com/apps](https://api.slack.com/apps) y crea una nueva App "From scratch"
2. En "OAuth & Permissions", agrega los scopes:
   - `chat:write` — para enviar mensajes
   - `chat:write.public` — para escribir en canales publicos sin ser miembro
3. Instala la App en tu workspace
4. Copia el **Bot User OAuth Token** (empieza con `xoxb-`)

**Paso 2: Configurar en SecureGuard**

```env
SLACK_BOT_TOKEN=xoxb-tu-token-aqui
SLACK_CHANNEL_ID=C1234567890   # ID del canal (no el nombre)
```

Para obtener el ID del canal: clic derecho en el canal -> "Copy link" -> el ID es la parte final de la URL.

**Paso 3: Invitar al bot al canal**

```
/invite @SecureGuard
```

### Configuracion DAST

> **ADVERTENCIA IMPORTANTE:** El agente DAST esta disenado exclusivamente para ambientes de **staging, desarrollo o QA**. NUNCA debe apuntar a URLs de produccion. El modo pasivo de ZAP no envia payloads maliciosos, pero genera trafico que puede alertar sistemas de monitoreo y en casos excepcionales afectar el estado de la aplicacion.

Para habilitar DAST, configura la politica del repositorio en el dashboard o via API:

```json
{
  "dast_enabled": true,
  "dast_allowed_urls": [
    "https://staging.miapp.com",
    "https://dev.miapp.internal"
  ],
  "dast_mode": "passive"
}
```

SecureGuard valida que las URLs de `dast_allowed_urls` no coincidan con dominios de produccion conocidos. Si se detecta un dominio de produccion, el escaneo DAST se cancela y se registra una advertencia en el audit log.

---

## Flujo completo de un hallazgo

El siguiente diagrama muestra el ciclo de vida de un hallazgo desde su deteccion hasta la notificacion al equipo:

```
Push/PR en GitHub
       |
       v
[Webhook Receiver]
  Verifica HMAC-SHA256
  Valida allowlist
       |
       v
[OrchestratorAgent]
  Clona repo en sandbox Docker efimero
  Planifica agentes a ejecutar
       |
       +--------+--------+--------+
       |        |        |        |
       v        v        v        v
   [SAST]  [Secrets] [Deps]   [DAST]
  Semgrep  Gitleaks  OSV      ZAP
  Bandit   (mask)    npm      (pasivo)
  ESLint            pip
       |        |        |        |
       +--------+--------+--------+
                     |
                     v
           [GovernanceAgent]
           Evalua contra politicas
           Asigna severidad final
                     |
           +---------+---------+
           |                   |
    CRITICAL/HIGH           MEDIUM/LOW
           |                   |
           v                   v
  [RemediationAgent]    [Log en BD]
  Llama Claude API      Notifica Slack
  Genera parche         (si aplica)
  (max 100 lineas ctx)
           |
           v
       [PRAgent]
       Crea branch
       Commit del parche
       Abre Pull Request
       Asigna reviewer
           |
           v
  [NotificationAgent]
  Mensaje Slack con:
  - Severidad y CWE
  - Archivo y linea
  - Descripcion tecnica
  - Link al PR
  - Link al finding
           |
           v
   === DECISION HUMANA ===
   Revisar PR en GitHub
   Aprobar o solicitar cambios
   Hacer MERGE (nunca automatico)
           |
           v
  [Post-merge retest]
  Nuevo scan automatico
  Verifica que el hallazgo se cierre
           |
           v
  Finding marcado RESOLVED
  Audit log actualizado
  Sandbox Docker destruido
```

---

## Referencia de API

La API REST de SecureGuard sigue el estandar OpenAPI 3.1. La documentacion interactiva completa esta disponible en `/docs` (Swagger UI) y `/redoc` (ReDoc) cuando el backend esta corriendo.

### Autenticacion

Todos los endpoints requieren un JWT en el header:

```
Authorization: Bearer <token>
```

Obtener token:
```
POST /api/v1/auth/login
Body: {"email": "...", "password": "..."}
Response: {"access_token": "...", "token_type": "bearer"}
```

### Endpoints principales

| Metodo | Path | Descripcion |
|--------|------|-------------|
| `POST` | `/api/v1/auth/login` | Autenticarse y obtener JWT |
| `GET` | `/api/v1/repositories` | Listar repositorios registrados |
| `POST` | `/api/v1/repositories` | Registrar un nuevo repositorio |
| `GET` | `/api/v1/repositories/{id}` | Detalle de un repositorio |
| `DELETE` | `/api/v1/repositories/{id}` | Eliminar un repositorio |
| `GET` | `/api/v1/findings` | Listar hallazgos (con filtros) |
| `GET` | `/api/v1/findings/{id}` | Detalle de un hallazgo |
| `POST` | `/api/v1/findings/{id}/approve-remediation` | Aprobar la generacion del PR |
| `POST` | `/api/v1/findings/{id}/dismiss` | Desestimar un hallazgo con justificacion |
| `GET` | `/api/v1/scans` | Listar escaneos ejecutados |
| `POST` | `/api/v1/scans` | Iniciar un escaneo manual |
| `GET` | `/api/v1/scans/{id}` | Estado y resultados de un escaneo |
| `GET` | `/api/v1/audit-log` | Consultar el audit log (solo Admin) |
| `GET` | `/api/v1/users` | Listar usuarios (solo Admin) |
| `POST` | `/api/v1/users` | Crear usuario (solo Admin) |
| `PUT` | `/api/v1/users/{id}/role` | Cambiar rol de usuario (solo Admin) |
| `POST` | `/api/v1/webhooks/github` | Receptor de webhooks (uso interno) |

> Nota: Para parametros de paginacion, filtros y esquemas de request/response completos, consulta la documentacion interactiva en `/docs`.

---

## Desarrollo

### Setup local sin Docker

Para un ciclo de desarrollo rapido sin levantar toda la infraestructura:

```bash
# 1. Clonar y entrar al directorio
git clone https://github.com/farmatodo/secureguard.git
cd secureguard/backend

# 2. Crear entorno virtual
python -m venv .venv
source .venv/bin/activate   # En Windows: .venv\Scripts\activate

# 3. Instalar dependencias
pip install -r requirements.txt
pip install -r requirements-dev.txt

# 4. Levantar dependencias de infraestructura unicamente
docker compose up db redis -d

# 5. Configurar variables de entorno
cp .env.example .env
# Editar .env con tus valores locales

# 6. Ejecutar migraciones
alembic upgrade head

# 7. Iniciar el servidor con hot-reload
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

El frontend:

```bash
cd ../frontend
npm install
npm run dev   # Levanta en http://localhost:3000
```

### Ejecutar tests

```bash
# Todos los tests con reporte de cobertura
make test

# Solo tests unitarios (rapidos, sin infraestructura)
make test-unit

# Solo tests de integracion (requiere db y redis corriendo)
make test-integration

# Con reporte HTML de cobertura
make test-coverage
```

La cobertura minima requerida es **70%**. El CI falla si no se alcanza.

Para ejecutar un test especifico:

```bash
docker compose exec backend pytest tests/test_agents/test_sast_agent.py -v
```

### Estructura del proyecto

```
secureguard/
├── backend/
│   ├── app/
│   │   ├── agents/                  # Los 9 agentes autonomos
│   │   │   ├── orchestrator.py
│   │   │   ├── sast_agent.py
│   │   │   ├── secret_scanner.py
│   │   │   ├── dependency_agent.py
│   │   │   ├── dast_agent.py
│   │   │   ├── governance_agent.py
│   │   │   ├── remediation_agent.py
│   │   │   ├── pr_agent.py
│   │   │   └── notification_agent.py
│   │   ├── api/
│   │   │   ├── v1/
│   │   │   │   ├── auth.py
│   │   │   │   ├── repositories.py
│   │   │   │   ├── findings.py
│   │   │   │   ├── scans.py
│   │   │   │   ├── users.py
│   │   │   │   └── audit_log.py
│   │   │   └── webhooks/
│   │   │       └── github.py
│   │   ├── core/
│   │   │   ├── config.py            # Configuracion desde variables de entorno
│   │   │   ├── security.py          # JWT, hashing, RBAC
│   │   │   ├── policies.py          # Motor de politicas de decision
│   │   │   └── audit.py             # Audit log inmutable
│   │   ├── models/
│   │   │   ├── repository.py
│   │   │   ├── finding.py
│   │   │   ├── scan.py
│   │   │   ├── user.py
│   │   │   └── audit_entry.py
│   │   ├── schemas/                 # Pydantic schemas para API
│   │   ├── services/
│   │   │   ├── github_service.py    # Integracion con GitHub API
│   │   │   ├── slack_service.py     # Integracion con Slack API
│   │   │   └── sandbox_service.py  # Gestion de sandboxes Docker
│   │   └── main.py                  # FastAPI app factory
│   ├── alembic/                     # Migraciones de base de datos
│   ├── config/
│   │   └── policies.yaml            # Politicas de decision por defecto
│   ├── secrets/                     # .gitignored — private keys
│   ├── tests/
│   │   ├── unit/
│   │   ├── integration/
│   │   └── fixtures/
│   ├── .env.example
│   ├── Dockerfile
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   ├── pages/
│   │   ├── hooks/
│   │   └── utils/
│   ├── public/
│   ├── Dockerfile
│   └── package.json
├── docs/
│   ├── architecture.md
│   ├── security-guide.md
│   └── examples.md
├── docker-compose.yml               # Produccion
├── docker-compose.dev.yml           # Desarrollo
├── Makefile
├── .github/
│   └── workflows/
│       ├── ci.yml
│       └── release.yml
└── README.md
```

---

## Seguridad

Para la guia completa de configuracion segura para produccion, consulta [docs/security-guide.md](docs/security-guide.md).

Principios de seguridad fundamentales de SecureGuard:

**Control humano obligatorio**
Los agentes NUNCA hacen merge automatico. El `PRAgent` crea el Pull Request en GitHub y lo asigna a los revisores configurados, pero el merge requiere aprobacion explicita de un humano con permisos de escritura en el repositorio. Este control es tecnico, no solo de politica: los tokens de instalacion del GitHub App tienen scope limitado a `pull_requests:write`, no `contents:write` en la rama principal.

**Mascarado de secretos**
Cualquier secreto detectado por Gitleaks se enmascara antes de aparecer en logs, notificaciones Slack, descripcion del PR o cualquier salida visible. El formato es: primeros 3 caracteres + `****` + ultimos 4 caracteres (ejemplo: `ghp****x4Tz`). El secreto completo solo se almacena encriptado en la base de datos, accesible unicamente por el equipo de seguridad (rol Admin).

**Sandboxes efimeros**
Cada analisis se ejecuta en un contenedor Docker creado especificamente para ese scan, con un volumen temporal montado. Al finalizar el analisis —exitoso o fallido— el contenedor y el volumen se destruyen automaticamente. Esto previene filtracion de codigo fuente entre analisis de distintos repositorios.

**Eliminacion de git hooks**
Al clonar un repositorio en el sandbox, SecureGuard elimina inmediatamente el directorio `.git/hooks/` para prevenir la ejecucion de hooks maliciosos que podrian existir en el repositorio analizado.

**Minimizacion de contexto al LLM**
El `RemediationAgent` envia al modelo Claude unicamente el fragmento de codigo relevante al hallazgo: maximo 50 lineas antes y 50 lineas despues de la linea afectada. Nunca se envia el repositorio completo, credenciales, variables de entorno ni informacion de la infraestructura.

**Audit log inmutable**
Cada accion de usuario y cada decision de agente genera una entrada en el audit log con: timestamp UTC, usuario o agente, accion, recurso afectado, resultado y hash SHA-256 que encadena con la entrada anterior (similar a una blockchain simplificada). El log es append-only a nivel de base de datos: ninguna aplicacion tiene permiso DELETE sobre la tabla `audit_log`.

---

## Contribuir

Las contribuciones son bienvenidas. Por favor, antes de abrir un Pull Request:

1. Lee la guia de seguridad en `docs/security-guide.md`
2. Asegurate de que los tests pasen con `make test`
3. La cobertura no debe bajar del 70%
4. Sigue el estilo de codigo: `make lint` debe pasar sin errores
5. Para cambios en los agentes, documenta el contrato de entrada/salida en el docstring
6. Abre un Issue primero para discutir cambios grandes antes de implementarlos

Para reportar una vulnerabilidad de seguridad en SecureGuard mismo, envia un email a security@farmatodo.com en lugar de abrir un Issue publico.

---

## Licencia

```
MIT License

Copyright (c) 2026 Farmatodo

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```
