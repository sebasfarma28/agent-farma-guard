# SecureGuard — Controles de Seguridad y Modelo de Amenazas

## 1. Modelo de Amenazas

### Activos a Proteger

| Activo | Confidencialidad | Integridad | Disponibilidad |
|--------|-----------------|-----------|----------------|
| Codigo fuente de repositorios | ALTA | ALTA | MEDIA |
| Secretos detectados (valores) | CRITICA | ALTA | MEDIA |
| Audit logs | ALTA | CRITICA | ALTA |
| Credenciales del sistema (Vault) | CRITICA | CRITICA | ALTA |
| Politicas de gobernanza | MEDIA | CRITICA | ALTA |
| Tokens de GitHub App | CRITICA | ALTA | ALTA |

### Actores de Amenaza

| Actor | Motivacion | Capacidad |
|-------|-----------|-----------|
| Atacante externo | Acceso a codigo o secretos | Media — requiere vulnerabilidad en API publica |
| Insider malicioso | Exfiltracion de propiedad intelectual | Alta — tiene credenciales validas |
| Repositorio malicioso | Comprometer el entorno de analisis | Media — codigo ejecutado en sandbox |
| Proveedor comprometido (Anthropic, GitHub) | Supply chain attack | Alta — control de infraestructura critica |

### Amenazas Prioritarias (STRIDE)

| Categoria | Amenaza | Control |
|-----------|---------|---------|
| Spoofing | Webhook falso de GitHub | Verificacion HMAC-SHA256 en cada webhook |
| Tampering | Modificacion de audit logs | Tabla append-only con trigger DB |
| Repudiation | Negacion de acciones | JWT + audit log con actor y timestamp |
| Information Disclosure | Exfiltracion via LLM | Limite 100 lineas, secretos enmascarados |
| Denial of Service | Flood de webhooks | Rate limiting por IP + por repo |
| Elevation of Privilege | Escalada via worker comprometido | RBAC enforced, workers sin privilegios de admin |

---

## 2. Controles de Seguridad por Capa

### 2.1 Capa de Red y Transporte

| Control | Implementacion | Estado |
|---------|---------------|--------|
| TLS 1.3 en toda comunicacion externa | nginx con TLS 1.3 minimo, HSTS habilitado | Requerido |
| Certificados de confianza | Let's Encrypt o CA corporativa | Requerido |
| Aislamiento de red de contenedores | `--network none` en sandbox Docker | Requerido |
| Firewalling interno | Solo puertos necesarios abiertos entre servicios | Requerido |
| Rate limiting de API | nginx + middleware FastAPI: 100 req/min por usuario | Requerido |

### 2.2 Autenticacion y Autorizacion

| Control | Implementacion | Estado |
|---------|---------------|--------|
| JWT con expiracion corta | Access token: 15 minutos, Refresh token: 7 dias | Requerido |
| RBAC en cada endpoint | Decorador `@require_role(Role.ANALYST)` en FastAPI | Requerido |
| Verificacion de webhook GitHub | HMAC-SHA256 con `webhook_secret` de Vault | Requerido |
| GitHub App installation token | Token de corta duracion (1h), renovado automaticamente | Requerido |
| MFA para roles Admin | Recomendado via proveedor de identidad externo (SSO) | Recomendado |
| Rotacion de secretos del sistema | Vault con lease automatico cada 30 dias | Requerido |

### 2.3 Proteccion de Datos

| Control | Implementacion | Estado |
|---------|---------------|--------|
| Enmascaramiento de secretos detectados | `mask_secret()` antes de cualquier persistencia o log | Requerido |
| Encriptacion en reposo — PostgreSQL | Encriptacion a nivel de disco (LUKS / RDS encryption) | Requerido |
| Encriptacion en reposo — S3 | SSE-KMS con rotacion automatica de claves | Requerido |
| Contexto minimo al LLM | Maximo 100 lineas; sin nombres de usuarios ni datos de produccion | Requerido |
| No logging de secretos | structlog con filtro de campos sensibles | Requerido |
| Limpieza de sandbox post-scan | `docker rm -f` + borrado de directorio temporal | Requerido |

### 2.4 Auditoria y Trazabilidad

| Control | Implementacion | Estado |
|---------|---------------|--------|
| Audit log inmutable | PostgreSQL append-only con trigger que rechaza UPDATE/DELETE | Requerido |
| Campos de audit log | event_id, timestamp, actor, action, resource_type, resource_id, ip_address | Requerido |
| Retencion de logs | 90 dias en DB, 1 ano en S3 (configurable) | Requerido |
| Alerta en anomalias | Intento de merge automatico, acceso a secretos no autorizado | Requerido |
| Log de llamadas al LLM | Timestamp, finding_id, tokens_usados (sin el codigo enviado) | Requerido |

### 2.5 Seguridad del Sandbox

| Control | Implementacion | Estado |
|---------|---------------|--------|
| Contenedor efimero | Nuevo contenedor por scan, destruido al finalizar | Requerido |
| Sin acceso a red | `--network none` para SAST, Secretos, Dependencias | Requerido |
| Red restringida para DAST | Solo IP:puerto de URL objetivo en allowlist | Requerido |
| Filesystem read-only | Solo `/tmp/workspace` es escribible | Requerido |
| Usuario no-root | `--user 1001:1001` en Docker run | Requerido |
| Limites de recursos | `--memory 2g --cpus 2 --stop-timeout 900` | Requerido |
| Sin acceso a secretos del host | Sin `-v /etc/secrets` ni variables sensibles en contenedor | Requerido |
| Imagen minima y auditada | Imagen base Alpine, actualizada mensualmente, escaneada con Trivy | Requerido |

---

## 3. Politicas de Gobernanza de Agentes

### 3.1 Tabla de Permisos de Agentes

| Agente | Puede leer codigo | Puede escribir a GitHub | Puede llamar LLM | Puede hacer merge |
|--------|------------------|------------------------|-----------------|------------------|
| Orquestador | Si (metadata) | No | No | NO |
| Agente SAST | Si (en sandbox) | No | No | NO |
| Agente Secretos | Si (en sandbox) | No | No | NO |
| Agente Dependencias | Si (manifests) | No | No | NO |
| Agente DAST | No (solo HTTP) | No | No | NO |
| Agente Remediacion | Si (snippet <= 100 lineas) | Si (branch + PR) | Si | NO |
| Agente Pruebas | Si (en sandbox) | No | No | NO |
| Agente Reporte | No (solo resultados DB) | No | No | NO |
| Agente Gobernanza | No | No | No | NO |

### 3.2 Politicas de Remediacion Automatica

Las siguientes politicas son configurables por el Admin y evaluadas por el Motor de Politicas antes de cualquier remediacion:

```
POLICY: auto_remediate_high
  condition: finding.severity == HIGH
             AND finding.lines_changed <= 10
             AND finding.files_changed <= 2
             AND repository.id IN allowlist
  action: ALLOW

POLICY: require_approval_critical
  condition: finding.severity == CRITICAL
  action: REQUIRE_APPROVAL
  notify: slack_channel = "#security-critical"

POLICY: block_merge
  condition: action.type == MERGE_PR
  action: BLOCK
  # Esta politica NO ES configurable. Es inmutable.

POLICY: block_secret_auto_rotate
  condition: finding.type == SECRET
             AND action.type == ROTATE_SECRET
  action: BLOCK
  # Los agentes NUNCA rotan secretos. Solo recomiendan.
```

### 3.3 Reglas Inmutables (no configurables por ningun rol)

Estas reglas no pueden ser modificadas por ningun usuario, incluyendo Admin. Estan codificadas en el sistema, no en la base de datos de politicas:

1. **NUNCA merge automatico.** El metodo merge no existe en `GitHubService`.
2. **NUNCA rotar secretos automaticamente.** Solo recomendacion en el PR.
3. **NUNCA enviar el valor completo de un secreto al LLM, Slack o logs.**
4. **NUNCA escanear URLs no incluidas en la allowlist** (aplica a DAST).
5. **NUNCA persistir codigo fuente completo fuera del sandbox** (maximo 100 lineas en DB).

---

## 4. Checklist de Seguridad para Despliegue

### Pre-Despliegue

- [ ] Clave privada RSA de GitHub App almacenada en Vault, no en imagen Docker ni repositorio.
- [ ] `WEBHOOK_SECRET` de GitHub generado con `openssl rand -hex 32` y almacenado en Vault.
- [ ] `ANTHROPIC_API_KEY` almacenada en Vault con acceso restringido al servicio de remediacion.
- [ ] Slack Bot token almacenado en Vault.
- [ ] PostgreSQL configurado con SSL obligatorio y usuario de servicio con permisos minimos.
- [ ] Redis configurado con autenticacion (requirepass) y sin exposicion publica.
- [ ] Imagen Docker de sandbox escaneada con Trivy sin vulnerabilidades CRITICAL/HIGH.
- [ ] Variables de entorno de produccion separadas de las de desarrollo.

### Post-Despliegue

- [ ] Verificar que el endpoint `/api/v1/health` responde 200.
- [ ] Verificar que un webhook de prueba de GitHub es aceptado (status 200) y rechazado si la firma es incorrecta (status 401).
- [ ] Verificar que un usuario con rol Developer no puede acceder a `/api/v1/admin/*`.
- [ ] Verificar que el audit log registra el intento de acceso no autorizado.
- [ ] Verificar que un scan de prueba completa el ciclo y crea un PR sin hacer merge.
- [ ] Verificar que los secretos detectados aparecen enmascarados en la UI y en Slack.
- [ ] Confirmar que el contenedor de sandbox es destruido tras el scan (`docker ps` no debe mostrar contenedores de analisis huerfanos).

### Monitoreo Continuo

- [ ] Alertas configuradas para: tasa de error > 5%, tiempo de scan > 20 minutos, fallo de Celery workers.
- [ ] Dashboard de Flower (Celery) accesible solo desde red interna.
- [ ] Rotacion de secrets en Vault configurada con lease de 30 dias.
- [ ] Actualizacion mensual de imagen Docker del sandbox (Trivy scan automatico en CI).
- [ ] Revision trimestral de politicas de gobernanza y roles de usuarios.

---

## 5. Respuesta a Incidentes

### Escenario 1: Secreto critico detectado en repositorio publico

1. El Agente de Secretos detecta el secreto y genera finding CRITICAL.
2. Alerta inmediata a canal `#security-critical` en Slack con tipo de secreto, repositorio y commit SHA.
3. El finding aparece en el dashboard con estado `REQUIRES_HUMAN_ACTION`.
4. El Security Analyst revisa el finding (valor enmascarado, solo tipo y ubicacion).
5. El Security Analyst aprueba la creacion del PR que remueve el secreto del codigo.
6. El Security Analyst rota el secreto manualmente en el sistema correspondiente.
7. SecureGuard NO rota el secreto automaticamente en ningun caso.

### Escenario 2: Worker comprometido

1. Detectado via anomalia en audit log (acciones fuera de scope del worker).
2. Accion inmediata: terminar el worker (`celery control shutdown -d worker@host`).
3. Rotar todos los secrets de Vault (el worker comprometido puede haber accedido a ellos).
4. Revocar installation tokens de GitHub App activos.
5. Revisar audit log de las ultimas 24 horas para identificar acciones no autorizadas.
6. Reconstruir imagen Docker del worker desde cero (no desde cache).

### Escenario 3: Llamada sospechosa al LLM con codigo completo

1. El audit log registra cada llamada al LLM con `tokens_in` count.
2. Si `tokens_in > 500` (equivalente a ~100 lineas), se genera alerta automatica.
3. El Security Analyst revisa el log de la tarea de remediacion correspondiente.
4. Si se confirma exfiltracion de codigo, se notifica al equipo de seguridad y se abre incidente formal.
5. La tarea de remediacion queda bloqueada hasta revision manual.
