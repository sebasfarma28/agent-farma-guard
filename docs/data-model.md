# SecureGuard — Modelo de Datos

## ERD Completo

```mermaid
erDiagram
    organizations ||--o{ repositories : "tiene"
    repositories ||--o{ scans : "tiene"
    scans ||--o{ findings : "genera"
    findings ||--o| vulnerabilities : "detalla"
    findings ||--o| secrets_detected : "detalla"
    findings ||--o| remediation_tasks : "origina"
    remediation_tasks ||--o| pull_requests : "genera"
    pull_requests ||--o{ retests : "tiene"
    pull_requests ||--o{ slack_notifications : "dispara"
    findings ||--o{ slack_notifications : "dispara"
    users ||--o{ audit_logs : "genera"
    roles ||--o{ users : "asignado a"
    policies ||--o{ organizations : "aplica a"

    organizations {
        uuid id PK
        string name
        string slug
        bigint github_org_id UK
        bigint github_installation_id
        jsonb allowlist_repositories
        jsonb settings
        boolean is_active
        timestamp created_at
        timestamp updated_at
    }

    repositories {
        uuid id PK
        uuid org_id FK
        string name
        string full_name UK
        bigint github_repo_id
        string default_branch
        jsonb languages
        string clone_url
        string ssh_url
        timestamp last_scan_at
        string scan_schedule
        boolean is_allowed
        jsonb settings
        timestamp created_at
        timestamp updated_at
    }

    scans {
        uuid id PK
        uuid repo_id FK
        string triggered_by
        enum scan_type
        enum status
        timestamp started_at
        timestamp completed_at
        string branch
        string commit_sha
        jsonb worker_task_ids
        text error_message
        jsonb findings_count
    }

    findings {
        uuid id PK
        uuid scan_id FK
        uuid repo_id FK
        string title
        text description
        enum severity
        enum category
        enum status
        string file_path
        int line_start
        int line_end
        text code_snippet
        string rule_id
        string cwe
        float cvss_score
        jsonb evidence
        text false_positive_reason
        timestamp created_at
        timestamp updated_at
    }

    vulnerabilities {
        uuid id PK
        uuid finding_id FK UK
        string cve_id
        string cwe_id
        float cvss_score
        string cvss_vector
        string affected_package
        string affected_version
        string fixed_version
        text description
        jsonb references
        string source
    }

    secrets_detected {
        uuid id PK
        uuid finding_id FK
        string secret_type
        string masked_value
        string file_path
        int line_number
        string commit_sha
        string detector_name
        boolean is_rotated
        timestamp rotation_recommended_at
    }

    remediation_tasks {
        uuid id PK
        uuid finding_id FK
        enum status
        text approach
        text diff_generated
        string branch_name
        uuid approved_by FK
        timestamp approved_at
        enum risk_level
        text llm_reasoning
        boolean auto_approved
        timestamp created_at
        timestamp updated_at
    }

    pull_requests {
        uuid id PK
        uuid remediation_task_id FK
        uuid repo_id FK
        int github_pr_number
        string github_pr_url
        string title
        text body
        string branch_name
        string base_branch
        enum status
        string created_by
        string merged_by
        timestamp merged_at
        timestamp closed_at
        boolean retest_passed
        timestamp created_at
    }

    retests {
        uuid id PK
        uuid pull_request_id FK
        uuid triggered_scan_id FK
        enum status
        jsonb findings_before
        jsonb findings_after
        boolean mitigation_confirmed
        text notes
        timestamp ran_at
        timestamp completed_at
    }

    slack_notifications {
        uuid id PK
        uuid finding_id FK
        uuid pull_request_id FK
        string channel
        text message
        enum status
        timestamp sent_at
        string error
        string slack_ts
    }

    audit_logs {
        uuid id PK
        uuid user_id FK
        string agent_name
        string action
        string resource_type
        string resource_id
        jsonb details
        string ip_address
        timestamp timestamp
        string result
    }

    users {
        uuid id PK
        string email UK
        string name
        string github_login
        bigint github_id
        uuid role_id FK
        boolean is_active
        timestamp last_login
        string api_key_hash
        timestamp created_at
        timestamp updated_at
    }

    roles {
        uuid id PK
        string name UK
        jsonb permissions
        string description
        boolean is_system
    }

    policies {
        uuid id PK
        string name UK
        text description
        jsonb rules
        boolean is_active
        jsonb applies_to_orgs
        uuid created_by FK
        timestamp created_at
        timestamp updated_at
    }
```

## Enums

### ScanType
| Valor | Descripcion |
|-------|-------------|
| FULL | Todos los agentes: SAST + Secrets + Deps + DAST (si configurado) |
| SAST_ONLY | Solo analisis estatico de codigo |
| SECRETS_ONLY | Solo deteccion de secretos |
| DEPS_ONLY | Solo analisis de dependencias |
| DAST_ONLY | Solo analisis dinamico (requiere target_url) |
| SCHEDULED | Disparado por cron programado |

### ScanStatus
PENDING → RUNNING → COMPLETED / FAILED / CANCELLED

### FindingSeverity
| Valor | CVSS | Descripcion |
|-------|------|-------------|
| CRITICAL | 9.0-10.0 | Explotable remotamente, impacto total |
| HIGH | 7.0-8.9 | Explotable con bajo esfuerzo |
| MEDIUM | 4.0-6.9 | Explotable con condiciones |
| LOW | 0.1-3.9 | Impacto limitado |
| INFO | N/A | Hallazgo informativo, buenas practicas |

### FindingCategory
SAST | SECRETS | DEPENDENCIES | DAST

### FindingStatus
OPEN → IN_REMEDIATION → REMEDIATED / FALSE_POSITIVE / ACCEPTED_RISK / CLOSED

### RemediationStatus
PENDING → APPROVED → IN_PROGRESS → COMPLETED / FAILED / REJECTED

### RiskLevel
LOW | MEDIUM | HIGH | CRITICAL

### PRStatus
OPEN | CLOSED | MERGED *(solo se setea por webhook, nunca por agente)*

## Estructura del campo `policies.rules` (JSON)

```json
{
  "auto_approve_severities": ["LOW", "MEDIUM"],
  "require_human_approval_for": ["CRITICAL", "HIGH"],
  "max_files_per_pr": 10,
  "max_lines_per_pr": 200,
  "allowed_languages": ["python", "javascript", "typescript", "go"],
  "dast_allowed_urls": ["https://staging.example.com"],
  "scan_schedule_cron": "0 2 * * 1",
  "notify_on_severity": ["CRITICAL", "HIGH"],
  "slack_channels": {
    "critical": "#security-alerts",
    "high": "#security-alerts",
    "medium": "#security-notifications",
    "scan_summary": "#security-summary"
  },
  "auto_create_pr_for_deps_only": true,
  "block_merge_on_open_criticals": true
}
```

## Notas de Seguridad del Modelo

1. **secrets_detected.masked_value**: SIEMPRE enmascarado. Formato: primeros 3 chars + **** + ultimos 4. Nunca almacenar valor completo.
2. **audit_logs**: Tabla append-only. Sin UPDATE ni DELETE en la aplicacion.
3. **pull_requests.merged_by**: Solo se puede setear mediante webhook de GitHub (merge humano). Los agentes no tienen acceso a este campo.
4. **findings.code_snippet**: Maximo 500 caracteres. Si contiene patrones de secretos, se enmascaran automaticamente antes de guardar.
