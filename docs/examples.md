# Ejemplos de Integracion

Esta guia contiene ejemplos de codigo listos para usar que cubren los casos de uso mas comunes al integrar con SecureGuard y con las herramientas que utiliza internamente.

**Requisitos previos para los ejemplos Python:**
```bash
pip install httpx PyJWT cryptography pygithub slack_sdk
```

---

## 1. Generar JWT para GitHub App (Python)

Los GitHub Apps no usan passwords ni Personal Access Tokens directamente. Para autenticarse, primero deben generar un JWT firmado con la private key (.pem), y luego usar ese JWT para obtener un Installation Token con permisos sobre repositorios especificos.

```python
import time
import jwt  # pip install PyJWT
from pathlib import Path


def generate_github_app_jwt(
    app_id: int,
    private_key_path: str,
    expiration_seconds: int = 600  # Maximo 600 segundos segun GitHub
) -> str:
    """
    Genera un JWT firmado con la private key del GitHub App.

    Args:
        app_id: El ID numerico del GitHub App (visible en la pagina de la App)
        private_key_path: Ruta al archivo .pem descargado de GitHub
        expiration_seconds: Duracion del JWT (max 600 segundos)

    Returns:
        JWT como string, listo para usar en el header Authorization
    """
    private_key = Path(private_key_path).read_text()

    now = int(time.time())
    payload = {
        "iss": app_id,           # Issuer: ID del GitHub App
        "iat": now - 60,         # Issued at: 60s en el pasado para compensar clock skew
        "exp": now + expiration_seconds,  # Expiracion
    }

    token = jwt.encode(
        payload=payload,
        key=private_key,
        algorithm="RS256"
    )

    return token


# Uso:
if __name__ == "__main__":
    jwt_token = generate_github_app_jwt(
        app_id=123456,
        private_key_path="/app/secrets/github-app.pem"
    )
    print(f"JWT generado: {jwt_token[:50]}...")
```

---

## 2. Obtener Installation Token

El Installation Token es el token temporal (1 hora) con el que los agentes realmente interactuan con los repositorios. Se obtiene usando el JWT del ejemplo anterior.

```python
import httpx
from typing import Optional


async def get_installation_token(
    installation_id: int,
    jwt_token: str,
    repositories: Optional[list[str]] = None
) -> dict:
    """
    Obtiene un Installation Token para una instalacion especifica del GitHub App.

    Args:
        installation_id: ID de la instalacion (visible en webhooks o via API)
        jwt_token: JWT generado con generate_github_app_jwt()
        repositories: Lista de nombres de repos a incluir (opcional, sin org prefix)
                      Si es None, incluye todos los repos de la instalacion

    Returns:
        Dict con 'token' (str), 'expires_at' (str ISO8601), 'permissions' (dict)
    """
    url = f"https://api.github.com/app/installations/{installation_id}/access_tokens"

    headers = {
        "Authorization": f"Bearer {jwt_token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }

    body = {}
    if repositories:
        body["repositories"] = repositories

    async with httpx.AsyncClient() as client:
        response = await client.post(url, headers=headers, json=body)
        response.raise_for_status()
        return response.json()


# Uso asincrono:
import asyncio

async def main():
    from examples import generate_github_app_jwt

    jwt_token = generate_github_app_jwt(
        app_id=123456,
        private_key_path="/app/secrets/github-app.pem"
    )

    token_data = await get_installation_token(
        installation_id=78901234,
        jwt_token=jwt_token,
        repositories=["mi-repositorio"]  # Solo este repo
    )

    print(f"Token: {token_data['token'][:20]}...")
    print(f"Expira: {token_data['expires_at']}")
    print(f"Permisos: {token_data['permissions']}")

asyncio.run(main())
```

---

## 3. Crear un Pull Request via API

El `PRAgent` usa este patron para crear los PRs de remediacion. El flujo completo incluye: crear una branch, hacer commit de los cambios y abrir el PR.

```python
from github import Github, GithubException  # pip install PyGithub
from github.InputGitTreeElement import InputGitTreeElement


def create_remediation_pull_request(
    installation_token: str,
    repo_full_name: str,
    branch_name: str,
    file_path: str,
    new_content: str,
    pr_title: str,
    pr_body: str,
    base_branch: str = "main",
    reviewers: list[str] = None
) -> str:
    """
    Crea una branch con el codigo remediado y abre un Pull Request.

    Args:
        installation_token: Token obtenido via get_installation_token()
        repo_full_name: "organizacion/repositorio"
        branch_name: Nombre de la nueva branch (ej: "secureguard/fix-sql-injection-abc123")
        file_path: Ruta del archivo a modificar (ej: "src/database/queries.py")
        new_content: Contenido completo del archivo remediado
        pr_title: Titulo del PR
        pr_body: Cuerpo del PR con descripcion tecnica
        base_branch: Branch base donde se abrira el PR
        reviewers: Lista de usernames de GitHub para asignar como revisores

    Returns:
        URL del Pull Request creado
    """
    g = Github(installation_token)
    repo = g.get_repo(repo_full_name)

    # 1. Obtener el SHA del commit HEAD de la branch base
    base_ref = repo.get_git_ref(f"heads/{base_branch}")
    base_sha = base_ref.object.sha

    # 2. Crear la nueva branch desde el HEAD actual
    try:
        repo.create_git_ref(
            ref=f"refs/heads/{branch_name}",
            sha=base_sha
        )
    except GithubException as e:
        if e.status == 422:  # Branch ya existe
            print(f"Branch {branch_name} ya existe, continuando...")
        else:
            raise

    # 3. Obtener el SHA del archivo actual (necesario para actualizarlo)
    try:
        current_file = repo.get_contents(file_path, ref=base_branch)
        current_sha = current_file.sha
    except GithubException:
        current_sha = None  # Archivo nuevo

    # 4. Crear o actualizar el archivo en la nueva branch
    import base64
    content_bytes = new_content.encode("utf-8")

    if current_sha:
        repo.update_file(
            path=file_path,
            message=f"fix: remediation applied by SecureGuard\n\n{pr_title}",
            content=content_bytes,
            sha=current_sha,
            branch=branch_name
        )
    else:
        repo.create_file(
            path=file_path,
            message=f"fix: remediation applied by SecureGuard\n\n{pr_title}",
            content=content_bytes,
            branch=branch_name
        )

    # 5. Crear el Pull Request
    pr = repo.create_pull(
        title=pr_title,
        body=pr_body,
        head=branch_name,
        base=base_branch,
        draft=False
    )

    # 6. Asignar revisores si se especificaron
    if reviewers:
        pr.create_review_request(reviewers=reviewers)

    return pr.html_url


# Uso:
pr_url = create_remediation_pull_request(
    installation_token="ghs_...",
    repo_full_name="miorg/backend",
    branch_name="secureguard/fix-sql-injection-f3a8b2",
    file_path="app/database/users.py",
    new_content="# contenido remediado aqui...",
    pr_title="[SecureGuard] fix: SQL Injection en users.py:45 (CWE-89)",
    pr_body="## Hallazgo\n\nSQL Injection detectado...",
    reviewers=["lider-de-seguridad", "tech-lead"]
)

print(f"PR creado: {pr_url}")
```

---

## 4. Enviar notificacion a Slack con Block Kit

El `NotificationAgent` usa Block Kit para enviar mensajes formateados con contexto suficiente para que el equipo de seguridad entienda el hallazgo sin tener que abrir SecureGuard.

```python
from slack_sdk import WebClient  # pip install slack_sdk
from slack_sdk.errors import SlackApiError


def send_security_finding_notification(
    slack_token: str,
    channel_id: str,
    severity: str,         # CRITICAL, HIGH, MEDIUM, LOW
    finding_title: str,
    repository: str,
    file_path: str,
    line_number: int,
    cwe: str,              # Ej: "CWE-89: SQL Injection"
    description: str,
    pr_url: str = None,
    finding_url: str = None
) -> str:
    """
    Envia una notificacion de hallazgo de seguridad a Slack usando Block Kit.
    Retorna el timestamp del mensaje (ts) para usar en thread replies.
    """
    SEVERITY_EMOJI = {
        "CRITICAL": ":red_circle:",
        "HIGH": ":large_orange_circle:",
        "MEDIUM": ":large_yellow_circle:",
        "LOW": ":white_circle:",
    }

    SEVERITY_COLOR = {
        "CRITICAL": "#FF0000",
        "HIGH": "#FF6600",
        "MEDIUM": "#FFCC00",
        "LOW": "#AAAAAA",
    }

    emoji = SEVERITY_EMOJI.get(severity, ":white_circle:")
    color = SEVERITY_COLOR.get(severity, "#AAAAAA")

    blocks = [
        {
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": f"{emoji} SecureGuard: {severity} - {finding_title}"
            }
        },
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*Repositorio:*\n`{repository}`"},
                {"type": "mrkdwn", "text": f"*Severidad:*\n`{severity}`"},
                {"type": "mrkdwn", "text": f"*Archivo:*\n`{file_path}:{line_number}`"},
                {"type": "mrkdwn", "text": f"*CWE:*\n`{cwe}`"},
            ]
        },
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": f"*Descripcion:*\n{description}"
            }
        },
    ]

    # Agregar botones de accion si hay URLs disponibles
    action_elements = []
    if pr_url:
        action_elements.append({
            "type": "button",
            "text": {"type": "plain_text", "text": "Ver Pull Request"},
            "url": pr_url,
            "style": "primary"
        })
    if finding_url:
        action_elements.append({
            "type": "button",
            "text": {"type": "plain_text", "text": "Ver en SecureGuard"},
            "url": finding_url
        })

    if action_elements:
        blocks.append({
            "type": "actions",
            "elements": action_elements
        })

    client = WebClient(token=slack_token)

    try:
        response = client.chat_postMessage(
            channel=channel_id,
            text=f"[{severity}] {finding_title} en {repository}",  # Fallback para notificaciones
            blocks=blocks,
            attachments=[{"color": color}]
        )
        return response["ts"]
    except SlackApiError as e:
        raise RuntimeError(f"Error enviando a Slack: {e.response['error']}")


# Uso:
ts = send_security_finding_notification(
    slack_token="xoxb-...",
    channel_id="C1234567890",
    severity="HIGH",
    finding_title="SQL Injection en UserRepository",
    repository="miorg/backend",
    file_path="app/database/users.py",
    line_number=45,
    cwe="CWE-89: Improper Neutralization of Special Elements",
    description="Concatenacion directa de input en query SQL sin parametrizacion.",
    pr_url="https://github.com/miorg/backend/pull/42",
    finding_url="https://secureguard.miempresa.com/findings/abc-123"
)
print(f"Mensaje enviado, ts: {ts}")
```

---

## 5. Ejecutar Semgrep programaticamente

```python
import subprocess
import json
import tempfile
from pathlib import Path


def run_semgrep_scan(
    target_path: str,
    config: str = "p/owasp-top-ten",
    additional_configs: list[str] = None,
    timeout_seconds: int = 300
) -> list[dict]:
    """
    Ejecuta Semgrep y retorna la lista de findings parseados.

    Args:
        target_path: Directorio o archivo a escanear
        config: Config principal (puede ser un ruleset de semgrep.dev o path local)
        additional_configs: Configs adicionales a aplicar en paralelo
        timeout_seconds: Timeout maximo para el proceso

    Returns:
        Lista de dicts con: check_id, path, start.line, message, severity, metadata
    """
    output_file = tempfile.mktemp(suffix=".json")

    cmd = [
        "semgrep",
        "--config", config,
        "--json",
        "--output", output_file,
        "--no-rewrite-rule-ids",
        "--timeout", str(timeout_seconds),
        target_path
    ]

    if additional_configs:
        for cfg in additional_configs:
            cmd.extend(["--config", cfg])

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_seconds + 30
        )
        # Semgrep retorna exit code 1 si encuentra findings, 0 si no hay, >1 si hay error
        if result.returncode > 1:
            raise RuntimeError(f"Semgrep error: {result.stderr}")

    except subprocess.TimeoutExpired:
        raise RuntimeError(f"Semgrep timeout despues de {timeout_seconds}s")

    # Parsear el JSON de salida
    output_path = Path(output_file)
    if not output_path.exists():
        return []

    with open(output_file) as f:
        semgrep_output = json.load(f)

    output_path.unlink(missing_ok=True)

    findings = []
    for result in semgrep_output.get("results", []):
        findings.append({
            "rule_id": result["check_id"],
            "file": result["path"],
            "line": result["start"]["line"],
            "col": result["start"]["col"],
            "message": result["extra"]["message"],
            "severity": result["extra"]["severity"],  # ERROR, WARNING, INFO
            "cwe": result["extra"].get("metadata", {}).get("cwe", []),
            "owasp": result["extra"].get("metadata", {}).get("owasp", []),
            "snippet": result["extra"].get("lines", ""),
        })

    return findings


# Ejemplo de uso en shell:
# semgrep --config p/owasp-top-ten --json --output results.json ./src

# Uso Python:
findings = run_semgrep_scan(
    target_path="./src",
    config="p/owasp-top-ten",
    additional_configs=["p/python", "p/secrets"]
)

for f in findings:
    print(f"[{f['severity']}] {f['file']}:{f['line']} - {f['rule_id']}")
    print(f"  {f['message'][:100]}")
```

---

## 6. Ejecutar Gitleaks y parsear resultados

```python
import subprocess
import json
import os


def run_gitleaks_scan(
    repo_path: str,
    gitleaks_config: str = None,
    scan_depth: int = 0  # 0 = historial completo
) -> list[dict]:
    """
    Ejecuta Gitleaks y retorna los secretos detectados (enmascarados).

    Args:
        repo_path: Ruta al repositorio clonado
        gitleaks_config: Path a .gitleaks.toml personalizado (opcional)
        scan_depth: Numero de commits a escanear (0 = todos)

    Returns:
        Lista de dicts con secreto enmascarado, regla, archivo, linea, commit
    """
    output_file = "/tmp/gitleaks-report.json"

    cmd = [
        "gitleaks",
        "detect",
        "--source", repo_path,
        "--report-format", "json",
        "--report-path", output_file,
        "--no-banner",
        "--exit-code", "0"  # No fallar con exit 1 si hay findings
    ]

    if gitleaks_config:
        cmd.extend(["--config", gitleaks_config])

    if scan_depth > 0:
        cmd.extend(["--log-opts", f"--max-count={scan_depth}"])

    result = subprocess.run(cmd, capture_output=True, text=True)

    # Exit code 1 = se encontraron secretos (esperado)
    # Exit code 0 = sin secretos
    # Exit code 2+ = error de configuracion
    if result.returncode >= 2:
        raise RuntimeError(f"Gitleaks error: {result.stderr}")

    if not os.path.exists(output_file):
        return []

    with open(output_file) as f:
        content = f.read().strip()
        if not content or content == "null":
            return []
        raw_findings = json.loads(content)

    os.unlink(output_file)

    def mask_secret(secret: str) -> str:
        if len(secret) < 10:
            return "*" * len(secret)
        return f"{secret[:3]}****{secret[-4:]}"

    findings = []
    for item in (raw_findings or []):
        findings.append({
            "rule_id": item.get("RuleID", "unknown"),
            "description": item.get("Description", ""),
            "file": item.get("File", ""),
            "line": item.get("StartLine", 0),
            "commit": item.get("Commit", "HEAD"),
            "author": item.get("Author", ""),
            "date": item.get("Date", ""),
            "secret_masked": mask_secret(item.get("Secret", "")),
            "match_masked": mask_secret(item.get("Match", "")),
            "tags": item.get("Tags", []),
        })

    return findings


# Ejemplo de uso en shell:
# gitleaks detect --source . --report-format json --report-path report.json

# Uso Python:
secrets = run_gitleaks_scan(repo_path="./repo-clonado")
for s in secrets:
    print(f"[SECRET] {s['rule_id']} en {s['file']}:{s['line']}")
    print(f"  Secreto: {s['secret_masked']} | Commit: {s['commit'][:8]}")
```

---

## 7. Ejecutar OSV Scanner

```python
import subprocess
import json


def run_osv_scanner(
    project_path: str,
    lockfile_path: str = None
) -> list[dict]:
    """
    Ejecuta OSV Scanner para detectar vulnerabilidades en dependencias.

    Args:
        project_path: Ruta al directorio del proyecto
        lockfile_path: Ruta especifica a un lockfile (opcional)
                       Ej: "requirements.txt", "package-lock.json", "go.sum"

    Returns:
        Lista de vulns con package, version, vuln_id, severity, fixed_version
    """
    cmd = ["osv-scanner", "--format", "json"]

    if lockfile_path:
        cmd.extend(["--lockfile", lockfile_path])
    else:
        cmd.extend(["--recursive", project_path])

    result = subprocess.run(cmd, capture_output=True, text=True)

    # Exit code 1 = vulnerabilidades encontradas
    # Exit code 0 = sin vulnerabilidades
    # Exit code 127 = comando no encontrado
    if result.returncode > 1 and not result.stdout:
        raise RuntimeError(f"OSV Scanner error: {result.stderr}")

    if not result.stdout.strip():
        return []

    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError:
        return []

    findings = []
    for result_item in report.get("results", []):
        source = result_item.get("source", {})
        for package_result in result_item.get("packages", []):
            pkg = package_result.get("package", {})
            for vuln in package_result.get("vulnerabilities", []):
                # Extraer la version con fix si existe
                fixed_version = None
                for affected in vuln.get("affected", []):
                    for r in affected.get("ranges", []):
                        for event in r.get("events", []):
                            if "fixed" in event:
                                fixed_version = event["fixed"]
                                break

                # Obtener CVSS score si esta disponible
                severity_score = None
                for severity in vuln.get("severity", []):
                    if severity.get("type") == "CVSS_V3":
                        severity_score = severity.get("score")
                        break

                findings.append({
                    "package_name": pkg.get("name"),
                    "package_version": pkg.get("version"),
                    "ecosystem": pkg.get("ecosystem"),
                    "vuln_id": vuln.get("id"),
                    "summary": vuln.get("summary", ""),
                    "severity_score": severity_score,
                    "fixed_version": fixed_version,
                    "aliases": vuln.get("aliases", []),
                    "source_file": source.get("path"),
                })

    return findings


# Ejemplo de uso en shell:
# osv-scanner --lockfile requirements.txt --format json
# osv-scanner --recursive ./proyecto --format json

# Uso Python:
vulns = run_osv_scanner(project_path="./mi-proyecto")
for v in vulns:
    print(f"[{v['vuln_id']}] {v['package_name']}=={v['package_version']}")
    if v['fixed_version']:
        print(f"  Fix disponible en version: {v['fixed_version']}")
    print(f"  Score CVSS: {v['severity_score']}")
```

---

## 8. Registrar un repositorio via API REST

### Con curl

```bash
# 1. Autenticarse y obtener JWT
TOKEN=$(curl -s -X POST https://secureguard.miempresa.com/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@empresa.com","password":"mi-password"}' \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")

# 2. Registrar el repositorio
curl -X POST https://secureguard.miempresa.com/api/v1/repositories \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "full_name": "miorg/backend",
    "installation_id": 78901234,
    "scan_on_push": true,
    "scan_on_pr": true,
    "dast_enabled": false,
    "policy_overrides": {
      "auto_pr_on_high": true,
      "auto_pr_on_medium": false
    }
  }'
```

### Con Python requests

```python
import requests


def register_repository(
    base_url: str,
    jwt_token: str,
    full_name: str,
    installation_id: int,
    scan_on_push: bool = True,
    scan_on_pr: bool = True,
    dast_enabled: bool = False
) -> dict:
    """
    Registra un repositorio en SecureGuard para monitoreo continuo.

    Args:
        base_url: URL base de la API (ej: "https://secureguard.miempresa.com")
        jwt_token: JWT obtenido via login
        full_name: "organizacion/repositorio"
        installation_id: ID de la instalacion del GitHub App en este repo/org
        scan_on_push: Escanear automaticamente en cada push
        scan_on_pr: Escanear PRs entrantes
        dast_enabled: Habilitar DAST (solo para repos de staging)

    Returns:
        Dict con los datos del repositorio registrado, incluyendo su ID
    """
    url = f"{base_url}/api/v1/repositories"
    headers = {
        "Authorization": f"Bearer {jwt_token}",
        "Content-Type": "application/json"
    }
    payload = {
        "full_name": full_name,
        "installation_id": installation_id,
        "scan_on_push": scan_on_push,
        "scan_on_pr": scan_on_pr,
        "dast_enabled": dast_enabled,
    }

    response = requests.post(url, headers=headers, json=payload)
    response.raise_for_status()
    return response.json()


# Uso:
repo = register_repository(
    base_url="https://secureguard.miempresa.com",
    jwt_token="eyJ...",
    full_name="miorg/backend",
    installation_id=78901234,
    scan_on_push=True
)

print(f"Repositorio registrado con ID: {repo['id']}")
print(f"Estado: {repo['status']}")
```

---

## 9. Aprobar una remediacion via API

Cuando el `GovernanceAgent` determina que un hallazgo CRITICAL o HIGH requiere aprobacion humana antes de generar el PR, el analista de seguridad debe aprobarlo explicitamente.

### Con curl

```bash
# Aprobar la generacion del PR para un hallazgo
curl -X POST https://secureguard.miempresa.com/api/v1/findings/FINDING_ID/approve-remediation \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "comment": "Revisado el contexto, aprobado para generar PR automatico",
    "priority": "high"
  }'
```

### Con Python

```python
import requests
from datetime import datetime


def approve_remediation(
    base_url: str,
    jwt_token: str,
    finding_id: str,
    comment: str = "",
    priority: str = "normal"
) -> dict:
    """
    Aprueba la generacion de un PR de remediacion para un hallazgo especifico.

    Requiere rol: Analyst o Admin.
    Para hallazgos CRITICAL/HIGH, solo Analyst o Admin pueden aprobar.

    Args:
        base_url: URL base de la API
        jwt_token: JWT del usuario que aprueba
        finding_id: UUID del finding en SecureGuard
        comment: Comentario de justificacion (recomendado para audit trail)
        priority: "critical", "high", "normal" (afecta la cola de procesamiento)

    Returns:
        Dict con estado actualizado del finding y URL del PR si ya fue creado
    """
    url = f"{base_url}/api/v1/findings/{finding_id}/approve-remediation"
    headers = {
        "Authorization": f"Bearer {jwt_token}",
        "Content-Type": "application/json"
    }
    payload = {
        "comment": comment,
        "priority": priority,
        "approved_at": datetime.utcnow().isoformat() + "Z"
    }

    response = requests.post(url, headers=headers, json=payload)

    if response.status_code == 403:
        raise PermissionError("No tienes permisos para aprobar remediaciones de esta severidad")

    if response.status_code == 409:
        raise ValueError("Este finding ya fue aprobado o tiene un PR activo")

    response.raise_for_status()
    result = response.json()

    print(f"Finding {finding_id} aprobado")
    print(f"Estado: {result['status']}")
    if result.get('pr_url'):
        print(f"PR creado: {result['pr_url']}")

    return result


# Aprobar multiples findings de una vez
def bulk_approve_findings(
    base_url: str,
    jwt_token: str,
    finding_ids: list[str],
    comment: str = "Aprobacion masiva post-revision"
) -> list[dict]:
    results = []
    for fid in finding_ids:
        try:
            result = approve_remediation(base_url, jwt_token, fid, comment)
            results.append({"id": fid, "status": "approved", "pr_url": result.get("pr_url")})
        except Exception as e:
            results.append({"id": fid, "status": "error", "error": str(e)})
    return results
```

---

## 10. Verificar firma de webhook GitHub

Este es el control de seguridad mas critico del receptor de webhooks. Sin esta verificacion, cualquier actor malicioso podria enviar eventos falsos a SecureGuard para desencadenar escaneos o acciones no autorizadas.

```python
import hashlib
import hmac
import json
from typing import Union


def verify_github_signature(
    payload_body: Union[bytes, str],
    signature_header: str,
    webhook_secret: str
) -> bool:
    """
    Verifica la firma HMAC-SHA256 de un webhook de GitHub.

    GitHub envia el header 'X-Hub-Signature-256' con el formato:
    'sha256=<hexdigest>'

    Args:
        payload_body: Cuerpo raw del request (bytes o str)
        signature_header: Valor del header X-Hub-Signature-256
        webhook_secret: El secret configurado en la GitHub App

    Returns:
        True si la firma es valida, False en caso contrario.
        SIEMPRE usar este return value, NUNCA lanzar excepcion de firma invalida
        desde un lugar donde el mensaje de error pueda filtrar informacion.
    """
    if not signature_header:
        return False

    if not signature_header.startswith("sha256="):
        return False

    # Normalizar el body a bytes
    if isinstance(payload_body, str):
        payload_body = payload_body.encode("utf-8")

    # Calcular el HMAC esperado
    expected_mac = hmac.new(
        key=webhook_secret.encode("utf-8"),
        msg=payload_body,
        digestmod=hashlib.sha256
    ).hexdigest()

    expected_signature = f"sha256={expected_mac}"

    # compare_digest es tiempo-constante: previene timing attacks
    # donde un atacante podria adivinar el secreto caracter por caracter
    # midiendo el tiempo de respuesta de la comparacion
    return hmac.compare_digest(
        expected_signature.encode("utf-8"),
        signature_header.encode("utf-8")
    )


# Ejemplo de uso en un handler de FastAPI
from fastapi import Request, HTTPException

async def github_webhook_handler(request: Request):
    signature = request.headers.get("X-Hub-Signature-256", "")
    body = await request.body()
    webhook_secret = "mi-webhook-secret-desde-env"

    if not verify_github_signature(body, signature, webhook_secret):
        # Loguear el intento fallido con IP para deteccion de anomalias
        import logging
        logging.warning(
            "Webhook con firma invalida recibido",
            extra={"client_ip": request.client.host}
        )
        raise HTTPException(status_code=401, detail="Firma invalida")

    # Procesar el evento solo si la firma es valida
    event_type = request.headers.get("X-GitHub-Event")
    payload = json.loads(body)

    return await process_github_event(event_type, payload)


# Test unitario para la funcion de verificacion
def test_verify_github_signature():
    secret = "mi-secreto-de-prueba"
    body = b'{"action": "push", "repository": {"full_name": "org/repo"}}'

    # Generar una firma valida
    valid_sig = "sha256=" + hmac.new(
        key=secret.encode(),
        msg=body,
        digestmod=hashlib.sha256
    ).hexdigest()

    assert verify_github_signature(body, valid_sig, secret) is True
    assert verify_github_signature(body, "sha256=firma-falsa", secret) is False
    assert verify_github_signature(body, "", secret) is False
    assert verify_github_signature(body, "md5=algo", secret) is False

    # Cuerpo modificado debe fallar aunque el formato sea correcto
    tampered_body = b'{"action": "push", "repository": {"full_name": "atacante/repo"}}'
    assert verify_github_signature(tampered_body, valid_sig, secret) is False

    print("Todos los tests de verificacion de firma pasaron.")


if __name__ == "__main__":
    test_verify_github_signature()
```
