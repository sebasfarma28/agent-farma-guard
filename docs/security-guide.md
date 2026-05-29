# Guia de Seguridad para Produccion

SecureGuard es una herramienta que accede a codigo fuente privado, genera tokens de acceso a APIs externas y tiene capacidad de crear Pull Requests en nombre de tu organizacion. Esta guia cubre los controles de seguridad que debes implementar antes de desplegar en produccion.

---

## 1. Seguridad del GitHub App

### Permisos minimos requeridos

El principio de minimo privilegio es critico aqui. La GitHub App NUNCA debe tener mas permisos de los listados a continuacion:

| Scope | Nivel | Justificacion |
|-------|-------|---------------|
| `contents` | Read | Clonar repositorios para analisis estatico |
| `pull_requests` | Write | Crear PRs de remediacion |
| `issues` | Write | Crear issues para hallazgos sin PR asociado |
| `metadata` | Read | Listar repos instalados (requerido por GitHub) |
| `members` (org) | Read | Verificar membresía para RBAC |

**Lo que la App explicitamente NO debe tener:**
- `contents: Write` — los agentes no deben poder hacer push a ramas protegidas
- `administration` — ningun nivel
- `secrets` — ningun nivel
- `environments` — ningun nivel
- `deployments` — ningun nivel

Revisa los permisos activos periodicamente en `github.com/organizations/TU_ORG/settings/apps`.

### Almacenamiento de la private key

La private key (.pem) del GitHub App es equivalente a una password maestra. Su compromiso permitiria a un atacante generar tokens de acceso a todos los repositorios donde esta instalada la App.

**Reglas de almacenamiento:**

1. La private key NUNCA debe incluirse dentro de la imagen Docker. Se monta como volumen en tiempo de ejecucion.
2. En desarrollo: almacenar en `backend/secrets/github-app.pem` (este directorio esta en `.gitignore`).
3. En produccion: usar HashiCorp Vault, AWS Secrets Manager o Azure Key Vault. Ver seccion 3.
4. Permisos del archivo: `chmod 600 github-app.pem` — solo lectura para el propietario.
5. El propietario debe ser el usuario con el que corre la aplicacion (UID 1000 en los contenedores de SecureGuard).

Verificacion rapida de que la key no esta en la imagen:

```bash
docker run --rm secureguard-backend:latest find /app -name "*.pem" 2>/dev/null
# La salida debe estar vacia
```

### Verificacion de firma HMAC en webhooks

Cada webhook enviado por GitHub incluye el header `X-Hub-Signature-256` con un HMAC-SHA256 del cuerpo firmado con tu `GITHUB_WEBHOOK_SECRET`. SecureGuard DEBE verificar esta firma antes de procesar cualquier evento.

El siguiente es el codigo de referencia implementado en `app/api/webhooks/github.py`:

```python
import hashlib
import hmac
from fastapi import Request, HTTPException
from app.core.config import settings


async def verify_github_webhook_signature(request: Request) -> bytes:
    """
    Verifica la firma HMAC-SHA256 del webhook de GitHub.
    Lanza HTTPException 401 si la firma es invalida o ausente.
    Retorna el cuerpo raw (bytes) si la firma es valida.
    """
    signature_header = request.headers.get("X-Hub-Signature-256")
    if not signature_header:
        raise HTTPException(
            status_code=401,
            detail="Header X-Hub-Signature-256 ausente"
        )

    if not signature_header.startswith("sha256="):
        raise HTTPException(
            status_code=401,
            detail="Formato de firma invalido"
        )

    body = await request.body()
    expected_signature = "sha256=" + hmac.new(
        key=settings.GITHUB_WEBHOOK_SECRET.encode("utf-8"),
        msg=body,
        digestmod=hashlib.sha256,
    ).hexdigest()

    # compare_digest previene timing attacks
    if not hmac.compare_digest(signature_header, expected_signature):
        raise HTTPException(
            status_code=401,
            detail="Firma de webhook invalida"
        )

    return body
```

**Importante:** Nunca uses comparacion directa con `==` para firmas. Siempre usa `hmac.compare_digest` para prevenir ataques de tiempo (timing attacks).

### Rotacion de la private key del App

Se recomienda rotar la private key del GitHub App cada 90 dias o inmediatamente si se sospecha un compromiso:

1. Ve a la pagina de la App en GitHub -> "Private keys"
2. Haz clic en "Generate a private key" — esto crea una NUEVA key sin invalidar la actual
3. Descarga la nueva key y actualiza el secreto en Vault/Secrets Manager
4. Despliega la nueva configuracion (rolling restart sin downtime)
5. Verifica que los webhooks siguen procesandose correctamente
6. Elimina la key antigua desde la pagina de GitHub

---

## 2. Controles de los Agentes

### Por que los agentes no pueden hacer merge

El control de no-merge es tecnico, no solo una politica documentada:

**Enforcement tecnico:**
- Los tokens de instalacion del GitHub App se generan con scope especifico. SecureGuard solicita tokens con `repositories: ["repo_name"]` y `permissions: {"pull_requests": "write", "contents": "read"}`. El scope `contents: write` no se solicita intencionalmente.
- Las ramas principales (`main`, `master`, `develop`) deben tener **Branch Protection Rules** configuradas en GitHub con "Require pull request reviews before merging" habilitado.
- El `PRAgent` usa el endpoint `POST /repos/{owner}/{repo}/pulls` para crear el PR y `POST /repos/{owner}/{repo}/pulls/{pull_number}/requested_reviewers` para asignar revisores. No tiene acceso al endpoint de merge.

**Como verificar:**
```bash
# El token de instalacion no debe poder hacer push directo
curl -H "Authorization: token $INSTALLATION_TOKEN" \
  -X POST https://api.github.com/repos/ORG/REPO/git/refs \
  -d '{"ref":"refs/heads/test","sha":"abc123"}'
# Debe retornar 403 Forbidden
```

### Allowlist de repositorios

La allowlist (`ALLOWED_REPOSITORIES`) es la primera linea de defensa contra el uso no autorizado de SecureGuard. Sin ella, cualquier repositorio donde se instale la App enviaria webhooks que SecureGuard procesaria.

La validacion ocurre en `app/api/webhooks/github.py` ANTES de encolar cualquier trabajo:

```python
def is_repository_allowed(full_name: str) -> bool:
    """
    Verifica si el repositorio esta en la allowlist.
    full_name formato: "organizacion/repositorio"
    """
    allowed = settings.ALLOWED_REPOSITORIES  # Lista desde .env

    if not allowed:
        # Sin allowlist configurada = denegar todo
        return False

    for entry in allowed:
        if entry.startswith("org:"):
            # Entrada tipo org: permite toda la org
            org = entry.removeprefix("org:")
            if full_name.startswith(f"{org}/"):
                return True
        elif entry == full_name:
            return True

    return False
```

Si un repositorio no esta en la allowlist, el webhook retorna HTTP 403 y se registra una entrada en el audit log con nivel WARNING.

### Mascarado de secretos

El mascarado ocurre en `app/core/security.py` y se aplica en todos los puntos de salida:

```python
def mask_secret(secret: str) -> str:
    """
    Enmascara un secreto para logging seguro.
    Retorna los primeros 3 y ultimos 4 caracteres visibles.
    Minimo: si el secreto tiene menos de 10 chars, retorna solo asteriscos.
    """
    if len(secret) < 10:
        return "*" * len(secret)
    return f"{secret[:3]}****{secret[-4:]}"
```

Puntos donde se aplica el mascarado:
- Logs del servidor (configurado a nivel de handler de logging)
- Cuerpo de notificaciones Slack
- Descripcion del Pull Request generado
- Respuesta de la API (endpoint GET `/api/v1/findings/{id}`)
- Almacenamiento en base de datos: el campo `secret_value` se almacena encriptado con AES-256-GCM

### Aislamiento de sandboxes

Cada escaneo crea un contenedor Docker temporal con las siguientes restricciones de seguridad:

```python
SANDBOX_CONFIG = {
    "network_disabled": True,        # Sin acceso a red
    "read_only": False,              # Necesita escribir resultados
    "mem_limit": "512m",             # Limite de memoria
    "cpu_quota": 50000,              # 50% de 1 CPU
    "security_opt": ["no-new-privileges"],
    "cap_drop": ["ALL"],             # Sin capabilities
    "user": "1000:1000",             # Usuario no-root
    "auto_remove": True,             # Se elimina al terminar
}
```

El directorio del repositorio clonado se monta como volumen nombrado que tambien se elimina al destruir el contenedor. Esto garantiza que el codigo fuente de un repositorio nunca persiste en el host despues del analisis.

Adicionalmente, al clonar se ejecuta:
```bash
rm -rf .git/hooks/    # Elimina hooks que podrian ejecutarse
rm -f .env .env.*     # Elimina archivos de configuracion local
```

### Minimizacion de contexto al LLM

El `RemediationAgent` implementa un extractor de contexto que limita estrictamente lo que se envia a la API de Claude:

```python
def extract_minimal_context(
    file_content: str,
    line_number: int,
    window: int = 50
) -> str:
    """
    Extrae un maximo de (window * 2) lineas alrededor del hallazgo.
    Por defecto: 50 lineas antes + 50 lineas despues = max 100 lineas.
    """
    lines = file_content.splitlines()
    start = max(0, line_number - window - 1)
    end = min(len(lines), line_number + window)
    return "\n".join(lines[start:end])
```

Lo que NUNCA se envia al LLM:
- Contenido de archivos `.env` o de configuracion con credenciales
- Variables de entorno del proceso
- Informacion de infraestructura (IPs, hostnames internos)
- Tokens o API keys presentes en el codigo (se enmascaran antes)
- Codigo fuera del contexto del hallazgo especifico

---

## 3. Gestion de Secretos

### Usando variables de entorno (minimo viable)

Adecuado para desarrollo o despliegues pequenos con acceso controlado al servidor:

```bash
# backend/.env — NUNCA commitear este archivo
DATABASE_URL=postgresql+asyncpg://sg:password@db:5432/secureguard
REDIS_URL=redis://redis:6379/0
SECRET_KEY=genera-con-openssl-rand-hex-32
GITHUB_APP_ID=123456
GITHUB_APP_PRIVATE_KEY_PATH=/app/secrets/github-app.pem
GITHUB_WEBHOOK_SECRET=genera-con-openssl-rand-hex-32
ANTHROPIC_API_KEY=sk-ant-api03-...
SLACK_BOT_TOKEN=xoxb-...
```

Permisos del archivo .env: `chmod 600 backend/.env`

### Usando HashiCorp Vault (recomendado para produccion)

**Setup de Vault:**

```bash
# 1. Instalar y arrancar Vault (ejemplo con Docker)
docker run -d --name vault \
  -p 8200:8200 \
  -e VAULT_DEV_ROOT_TOKEN_ID=root \
  hashicorp/vault:1.15

# 2. Configurar el engine de KV v2
export VAULT_ADDR=http://127.0.0.1:8200
export VAULT_TOKEN=root
vault secrets enable -path=secureguard kv-v2

# 3. Almacenar los secretos
vault kv put secureguard/production \
  database_url="postgresql+asyncpg://sg:pass@db:5432/secureguard" \
  secret_key="$(openssl rand -hex 32)" \
  github_app_id="123456" \
  github_webhook_secret="$(openssl rand -hex 32)" \
  anthropic_api_key="sk-ant-api03-..." \
  slack_bot_token="xoxb-..."

# 4. Crear policy de solo lectura para la app
vault policy write secureguard-app - <<EOF
path "secureguard/data/production" {
  capabilities = ["read"]
}
EOF

# 5. Crear un token con la policy
vault token create -policy=secureguard-app -ttl=8760h
```

El backend usa `hvac` para leer secretos al iniciar:

```python
# app/core/config.py
import hvac

def load_secrets_from_vault():
    client = hvac.Client(url=os.getenv("VAULT_ADDR"))
    client.token = os.getenv("VAULT_TOKEN")
    secret = client.secrets.kv.v2.read_secret_version(
        path="production",
        mount_point="secureguard"
    )
    return secret["data"]["data"]
```

### Usando AWS Secrets Manager (alternativa cloud)

```python
import boto3
import json

def load_secrets_from_aws(secret_name: str, region: str = "us-east-1") -> dict:
    client = boto3.client("secretsmanager", region_name=region)
    response = client.get_secret_value(SecretId=secret_name)
    return json.loads(response["SecretString"])

# Uso:
# secrets = load_secrets_from_aws("secureguard/production")
```

### Que credenciales almacenar

Lista completa de secretos que DEBEN estar en el gestor de secretos, no en variables de entorno planas:

| Secreto | Descripcion | Rotacion recomendada |
|---------|-------------|----------------------|
| `DATABASE_URL` | URL completa con password de PostgreSQL | 90 dias |
| `SECRET_KEY` | Clave para firmar JWTs de usuarios | 180 dias o si se sospecha compromiso |
| `GITHUB_APP_PRIVATE_KEY` | Contenido del archivo .pem | 90 dias |
| `GITHUB_WEBHOOK_SECRET` | Secret HMAC para webhooks | 90 dias |
| `ANTHROPIC_API_KEY` | API Key de Anthropic | Al rotar en consola Anthropic |
| `SLACK_BOT_TOKEN` | Token OAuth del bot de Slack | Al revocar y regenerar en Slack |
| `ENCRYPTION_KEY` | Clave AES para secretos en BD | 180 dias |

### Programa de rotacion recomendado

| Frecuencia | Accion |
|------------|--------|
| Cada 90 dias | Rotar GITHUB_APP_PRIVATE_KEY, GITHUB_WEBHOOK_SECRET, DATABASE_URL |
| Cada 180 dias | Rotar SECRET_KEY, ENCRYPTION_KEY |
| Inmediatamente | Cualquier secreto que aparezca en un log, PR, o reporte de Gitleaks |
| Al offboarding | Regenerar SECRET_KEY para invalidar todos los JWTs activos |

---

## 4. RBAC: Roles y Permisos

### Tabla completa de permisos por rol

| Accion | Admin | Analyst | Developer | Viewer |
|--------|-------|---------|-----------|--------|
| Ver dashboard | SI | SI | SI | SI |
| Ver listado de findings | SI | SI | SI | SI |
| Ver detalle de finding | SI | SI | SI | SI (sin secreto) |
| Ver audit log | SI | NO | NO | NO |
| Aprobar remediacion (CRITICAL/HIGH) | SI | SI | NO | NO |
| Aprobar remediacion (MEDIUM/LOW) | SI | SI | SI | NO |
| Desestimar finding | SI | SI | NO | NO |
| Iniciar scan manual | SI | SI | SI | NO |
| Registrar repositorio | SI | SI | NO | NO |
| Eliminar repositorio | SI | NO | NO | NO |
| Crear/editar usuarios | SI | NO | NO | NO |
| Cambiar roles de usuario | SI | NO | NO | NO |
| Crear API keys | SI | SI (propias) | SI (propias) | NO |
| Ver/editar politicas | SI | SI | NO | NO |
| Exportar audit log | SI | NO | NO | NO |

### Como crear usuarios y asignar roles via API

```bash
# Crear usuario con rol Analyst
curl -X POST https://tu-dominio.com/api/v1/users \
  -H "Authorization: Bearer $ADMIN_JWT" \
  -H "Content-Type: application/json" \
  -d '{
    "email": "analista@empresa.com",
    "password": "password-temporal-seguro",
    "full_name": "Ana Gomez",
    "role": "analyst"
  }'

# Cambiar rol de un usuario existente
curl -X PUT https://tu-dominio.com/api/v1/users/USER_ID/role \
  -H "Authorization: Bearer $ADMIN_JWT" \
  -H "Content-Type: application/json" \
  -d '{"role": "developer"}'
```

Los roles disponibles son: `admin`, `analyst`, `developer`, `viewer`.

### Uso de API keys para integraciones programaticas

Para CI/CD pipelines y scripts automatizados, usa API keys en lugar de JWTs de usuario:

```bash
# Crear API key para una integracion de CI/CD
curl -X POST https://tu-dominio.com/api/v1/api-keys \
  -H "Authorization: Bearer $ADMIN_JWT" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "ci-pipeline-staging",
    "role": "developer",
    "expires_at": "2027-01-01T00:00:00Z"
  }'
# Response: {"key": "sg_live_...", "id": "..."}
# Guarda la key inmediatamente, no se puede recuperar despues
```

Usar en requests:
```
Authorization: ApiKey sg_live_tu-key-aqui
```

---

## 5. Seguridad de Red

### Puertos expuestos y su proposito

| Puerto | Servicio | Expuesto al exterior | Notas |
|--------|----------|---------------------|-------|
| 80 | Nginx HTTP | SI (redirige a 443) | Solo para redirect a HTTPS |
| 443 | Nginx HTTPS | SI | Trafico de usuarios y webhooks |
| 8000 | FastAPI backend | NO (solo interno) | Accedido por Nginx via proxy_pass |
| 3000 | React dev server | NO en produccion | Solo en docker-compose.dev.yml |
| 5432 | PostgreSQL | NO | Solo accesible dentro de la red Docker |
| 6379 | Redis | NO | Solo accesible dentro de la red Docker |

### Trafico saliente requerido

SecureGuard necesita acceso saliente a estos destinos. Si tienes un firewall de salida (egress), configura estos allowlists:

| Destino | Puerto | Protocolo | Proposito |
|---------|--------|-----------|-----------|
| `api.github.com` | 443 | HTTPS | GitHub REST API |
| `*.github.com` | 443 | HTTPS | Webhooks y clonar repos (HTTPS) |
| `api.anthropic.com` | 443 | HTTPS | Claude API para remediaciones |
| `slack.com`, `api.slack.com` | 443 | HTTPS | Notificaciones Slack |
| `osv.dev` | 443 | HTTPS | OSV Scanner database |
| `registry-1.docker.io` | 443 | HTTPS | Imagenes de sandboxes |
| Tu servidor de Vault/Secrets | 8200 | HTTPS | Lectura de secretos |

### Configurar TLS/HTTPS con Let's Encrypt

Usando Nginx con Certbot (incluido en el docker-compose.prod.yml):

```bash
# Obtener certificado inicial
docker compose exec nginx certbot --nginx \
  -d tu-dominio.com \
  --non-interactive \
  --agree-tos \
  --email admin@tuempresa.com

# La renovacion automatica esta configurada via cron en el contenedor Nginx
# Verificar: docker compose exec nginx crontab -l
```

Configuracion de Nginx recomendada para seguridad TLS:

```nginx
# /etc/nginx/conf.d/secureguard.conf
server {
    listen 443 ssl http2;
    server_name tu-dominio.com;

    ssl_certificate /etc/letsencrypt/live/tu-dominio.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/tu-dominio.com/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256;
    ssl_prefer_server_ciphers off;

    add_header Strict-Transport-Security "max-age=63072000" always;
    add_header X-Content-Type-Options nosniff;
    add_header X-Frame-Options DENY;
    add_header Content-Security-Policy "default-src 'self'";
}
```

### Configurar firewall con UFW

```bash
# Politica por defecto: denegar todo
ufw default deny incoming
ufw default allow outgoing

# Permitir SSH desde IPs del equipo de ops
ufw allow from 203.0.113.0/24 to any port 22

# Permitir trafico web (webhooks de GitHub y usuarios)
ufw allow 80/tcp
ufw allow 443/tcp

# Activar
ufw enable
ufw status verbose
```

Los puertos 5432, 6379 y 8000 NUNCA deben estar en el firewall de entrada.

---

## 6. Audit y Compliance

### Retencion de logs recomendada

| Tipo de log | Retencion minima | Justificacion |
|-------------|-----------------|---------------|
| Audit log (acciones de usuario/agente) | 2 anos | SOC2, ISO27001, requisitos legales |
| Logs de acceso HTTP | 1 ano | PCI-DSS 10.7, deteccion de ataques historicos |
| Logs de aplicacion (INFO/ERROR) | 90 dias | Troubleshooting operativo |
| Resultados de scans | 1 ano | Trazabilidad de remediaciones |
| Secretos detectados (enmascarados) | 2 anos | Evidencia de deteccion temprana |

### Como exportar logs para SIEM

El audit log se puede exportar en formato JSON-Lines para ingestar en Splunk, Elastic SIEM, QRadar o Microsoft Sentinel:

```bash
# Exportar ultimos 30 dias en JSON-Lines
curl -X GET "https://tu-dominio.com/api/v1/audit-log/export" \
  -H "Authorization: Bearer $ADMIN_JWT" \
  -G \
  --data-urlencode "from=2026-04-29T00:00:00Z" \
  --data-urlencode "to=2026-05-29T23:59:59Z" \
  --data-urlencode "format=jsonlines" \
  -o audit-log-may-2026.jsonl
```

Para streaming continuo a Elastic, configura Filebeat apuntando al volumen de logs:

```yaml
# filebeat.yml
filebeat.inputs:
  - type: log
    paths:
      - /var/lib/docker/volumes/secureguard_audit_logs/_data/*.jsonl
    json.keys_under_root: true
    json.add_error_key: true

output.elasticsearch:
  hosts: ["https://tu-elastic:9200"]
  index: "secureguard-audit-%{+yyyy.MM}"
```

### Mapeo a frameworks de compliance

| Control de SecureGuard | SOC2 | ISO 27001 | PCI-DSS |
|------------------------|------|-----------|---------|
| Audit log inmutable | CC6.1, CC7.2 | A.12.4.1 | 10.1, 10.2 |
| RBAC con roles | CC6.3 | A.9.2.3 | 7.1, 7.2 |
| Deteccion de secretos | CC6.1 | A.9.4.3 | 6.3.1, 6.3.2 |
| SAST automatizado | CC7.1 | A.12.6.1 | 6.3.2 |
| Gestion de dependencias | CC7.1 | A.12.6.1 | 6.3.3 |
| No-merge automatico | CC6.6 | A.9.4.2 | 6.2.4 |
| Sandboxes efimeros | CC6.1 | A.12.4.4 | 6.3.1 |
| Webhooks con HMAC | CC6.7 | A.13.2.3 | 4.2.1 |

---

## 7. Respuesta ante Incidentes

### Si se detecta un secreto expuesto

**Playbook de respuesta (ejecutar en orden):**

1. **Revocar inmediatamente** el secreto desde la consola del servicio afectado:
   - Token GitHub: `github.com/settings/tokens` o `settings/apps`
   - API Key Anthropic: `console.anthropic.com`
   - Token Slack: `api.slack.com/apps`
   - Credencial de BD: `ALTER USER sg PASSWORD 'nuevo-password';`

2. **Generar nuevos secretos** y actualizar en Vault/Secrets Manager antes de reiniciar servicios.

3. **Investigar el alcance**: revisar el audit log para determinar si el secreto fue usado desde IPs o user-agents inusuales:
   ```bash
   curl "https://tu-dominio.com/api/v1/audit-log?action=github_api_call&from=FECHA_DETECCION" \
     -H "Authorization: Bearer $ADMIN_JWT"
   ```

4. **Notificar** al equipo de seguridad (security@farmatodo.com) con:
   - Que secreto se expuso
   - Donde aparecia (repositorio, archivo, linea)
   - Desde cuando estaba expuesto (fecha del commit)
   - Acciones de revocacion tomadas

5. **Documentar** el incidente en el sistema de tickets con evidencia del finding de Gitleaks y las acciones tomadas.

6. **Post-mortem** en 72 horas: como llego el secreto al repositorio y como prevenirlo.

### Si SecureGuard es comprometido

Si detectas acceso no autorizado a la plataforma SecureGuard:

1. **Contener inmediatamente:**
   ```bash
   docker compose down   # Detener todos los contenedores
   ufw deny 80,443       # Bloquear trafico de entrada temporalmente
   ```

2. **Revocar todos los tokens activos:**
   - Regenerar `SECRET_KEY` en Vault para invalidar todos los JWTs
   - Revocar la GitHub App private key y generar una nueva
   - Regenerar `GITHUB_WEBHOOK_SECRET`

3. **Preservar evidencia:**
   ```bash
   docker compose logs --no-color > incident-$(date +%Y%m%d).log
   pg_dump secureguard > incident-$(date +%Y%m%d).sql
   ```

4. **Notificar a GitHub** si sospechas que los tokens de instalacion fueron usados maliciosamente: `support.github.com`

5. **Restaurar desde backup limpio** despues de investigar el vector de ataque.

### Como contactar al equipo de seguridad

- **Email:** security@farmatodo.com
- **Severidad critica (24/7):** Abrir incidente en el sistema de oncall
- **Reporte de vulnerabilidades en SecureGuard:** security@farmatodo.com (NO abrir Issue publico en GitHub)

---

## 8. Checklist de Hardening para Produccion

Completa esta lista antes de considerar SecureGuard listo para produccion:

### TLS y Red
- [ ] HTTPS configurado con certificado valido (Let's Encrypt o CA corporativa)
- [ ] HTTP redirige automaticamente a HTTPS (301)
- [ ] TLS 1.2 y 1.3 habilitados, TLS 1.0 y 1.1 deshabilitados
- [ ] Header `Strict-Transport-Security` configurado
- [ ] Puertos 5432, 6379 y 8000 NO expuestos al exterior
- [ ] Firewall con politica deny-by-default configurado
- [ ] Solo puertos 80 y 443 accesibles desde internet

### Secretos y Credenciales
- [ ] Todos los secretos almacenados en Vault o Secrets Manager (no en .env plano)
- [ ] Archivo .env NO en el repositorio git (verificar con `git log --all -- .env`)
- [ ] Private key del GitHub App montada como volumen, no en la imagen
- [ ] `chmod 600` en todos los archivos de credenciales
- [ ] Programa de rotacion documentado y calendarizado

### GitHub App
- [ ] Permisos del App limitados al minimo requerido
- [ ] Webhook Secret configurado y verificacion HMAC activa
- [ ] `ALLOWED_REPOSITORIES` configurado con la lista exacta de repos
- [ ] Branch Protection Rules activas en ramas principales de repos monitoreados

### RBAC y Acceso
- [ ] Usuario administrador inicial con password fuerte
- [ ] Usuarios creados con el rol minimo necesario
- [ ] No hay cuentas de usuario con password por defecto
- [ ] API keys de CI/CD con fecha de expiracion configurada

### Observabilidad
- [ ] Audit log exportado a SIEM o centralizado
- [ ] Alertas configuradas para intentos de acceso fallidos (>5 en 5 min)
- [ ] Alertas para errores de verificacion de firma de webhook
- [ ] Retencion de logs configurada segun politica (minimo 1 ano para audit log)

### Infraestructura
- [ ] Imagenes Docker corriendo como usuario no-root (UID 1000)
- [ ] Backups automaticos de PostgreSQL configurados y probados
- [ ] Rate limiting activo en Nginx (max 100 req/min por IP para API)
- [ ] Sandboxes con limites de CPU y memoria configurados
- [ ] Docker socket protegido (montado solo en el servicio de backend, no expuesto)
- [ ] Imagen de produccion sin herramientas de debug (curl, wget, bash si es posible)

### DAST (si esta habilitado)
- [ ] `dast_allowed_urls` contiene SOLO URLs de staging/dev
- [ ] Ninguna URL de produccion en la allowlist de DAST
- [ ] ZAP configurado en modo pasivo (no activo)
