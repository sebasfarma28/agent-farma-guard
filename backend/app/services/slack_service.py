"""
SlackService — SecureGuard security notification service via Slack SDK.
Wraps AsyncWebClient to deliver Block Kit messages for scan results,
critical findings, secret exposure alerts, PR status, and approval requests.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Optional

import structlog
from slack_sdk.errors import SlackApiError
from slack_sdk.web.async_client import AsyncWebClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.slack_notification import SlackNotification, NotificationStatus


class SlackService:
    """Delivers security notifications to Slack channels using Block Kit."""

    def __init__(self) -> None:
        if settings.SLACK_BOT_TOKEN:
            self.client: Optional[AsyncWebClient] = AsyncWebClient(
                token=settings.SLACK_BOT_TOKEN
            )
        else:
            self.client = None  # Slack no configurado
        self.default_channel: str = settings.SLACK_DEFAULT_CHANNEL
        self.logger = structlog.get_logger(service="slack")

    # ------------------------------------------------------------------
    # Public notification methods
    # ------------------------------------------------------------------

    async def send_scan_completed(
        self, scan_data: dict, channel: str = None
    ) -> str:
        """Formatea un resumen de escaneo completado con conteos por severidad."""
        target_channel = channel or self.default_channel

        severity_counts = scan_data.get("severity_counts", {})
        critical = severity_counts.get("critical", 0)
        high = severity_counts.get("high", 0)
        medium = severity_counts.get("medium", 0)
        low = severity_counts.get("low", 0)
        total = scan_data.get("total_findings", critical + high + medium + low)
        repo = scan_data.get("repo", "desconocido")
        scan_id = scan_data.get("scan_id", "")
        dashboard_url = getattr(settings, "DASHBOARD_URL", "https://secureguard.local")

        severity_text = (
            f":red_circle: *Critical:* {critical}   "
            f":orange_circle: *High:* {high}   "
            f":yellow_circle: *Medium:* {medium}   "
            f":large_blue_circle: *Low:* {low}"
        )

        blocks = [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f":shield: Escaneo completado — {repo}",
                    "emoji": True,
                },
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        f"*Total de hallazgos:* {total}\n"
                        f"{severity_text}"
                    ),
                },
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"<{dashboard_url}/scans/{scan_id}|Ver resultados en el dashboard>",
                },
            },
            {"type": "divider"},
        ]

        fallback_text = (
            f"Escaneo completado en {repo}: "
            f"{critical} critical, {high} high, {medium} medium, {low} low."
        )
        return await self._send_message(
            channel=target_channel, text=fallback_text, blocks=blocks
        )

    async def send_critical_finding(
        self, finding: dict, pr_url: str = None, channel: str = None
    ) -> str:
        """Alerta urgente para findings críticos. NUNCA incluye valores de secretos."""
        target_channel = channel or self.default_channel

        title = finding.get("title", "Sin título")
        file_path = finding.get("file_path", "desconocido")
        finding_id = finding.get("id", "")
        dashboard_url = getattr(settings, "DASHBOARD_URL", "https://secureguard.local")

        pr_section = (
            f"\n*PR de remediación:* <{pr_url}|Ver PR>"
            if pr_url
            else ""
        )

        attachments = [
            {
                "color": "#FF0000",
                "blocks": [
                    {
                        "type": "header",
                        "text": {
                            "type": "plain_text",
                            "text": ":rotating_light: HALLAZGO CRITICO DETECTADO",
                            "emoji": True,
                        },
                    },
                    {
                        "type": "section",
                        "fields": [
                            {"type": "mrkdwn", "text": f"*Título:*\n{title}"},
                            {"type": "mrkdwn", "text": f"*Archivo:*\n`{file_path}`"},
                        ],
                    },
                    {
                        "type": "section",
                        "text": {
                            "type": "mrkdwn",
                            "text": (
                                f"<{dashboard_url}/findings/{finding_id}|Ver detalle en dashboard>"
                                f"{pr_section}"
                            ),
                        },
                    },
                    {
                        "type": "section",
                        "text": {
                            "type": "mrkdwn",
                            "text": (
                                ":warning: *El merge debe ser aprobado por un ingeniero humano* "
                                "antes de fusionar cualquier cambio relacionado con este hallazgo."
                            ),
                        },
                    },
                ],
            }
        ]

        fallback_text = f"CRITICO: {title} en {file_path}. Requiere aprobacion humana."
        return await self._send_message(
            channel=target_channel, text=fallback_text, attachments=attachments
        )

    async def send_pr_created(
        self, pr_data: dict, finding: dict, channel: str = None
    ) -> str:
        """Notifica la creacion de un PR de remediacion."""
        target_channel = channel or self.default_channel

        pr_number = pr_data.get("number", "?")
        pr_url = pr_data.get("url", "#")
        severity = finding.get("severity", "desconocida").upper()
        title = finding.get("title", "Sin título")

        severity_emoji = {
            "CRITICAL": ":red_circle:",
            "HIGH": ":orange_circle:",
            "MEDIUM": ":yellow_circle:",
            "LOW": ":large_blue_circle:",
        }.get(severity, ":white_circle:")

        blocks = [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": ":pull-request: PR de remediacion creado",
                    "emoji": True,
                },
            },
            {
                "type": "section",
                "fields": [
                    {
                        "type": "mrkdwn",
                        "text": f"*Severidad:*\n{severity_emoji} {severity}",
                    },
                    {"type": "mrkdwn", "text": f"*Hallazgo:*\n{title}"},
                ],
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        f"PR <{pr_url}|#{pr_number}> creado con fix propuesto. "
                        f"Requiere revision y merge humano."
                    ),
                },
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        ":warning: *El merge debe ser aprobado por un ingeniero humano.* "
                        "No fusionar automaticamente."
                    ),
                },
            },
        ]

        fallback_text = (
            f"PR #{pr_number} creado con fix propuesto para hallazgo {severity}: {title}. "
            f"Requiere revision y merge humano."
        )
        return await self._send_message(
            channel=target_channel, text=fallback_text, blocks=blocks
        )

    async def send_secret_detected(
        self,
        secret_type: str,
        file_path: str,
        pr_url: str = None,
        channel: str = None,
    ) -> str:
        """URGENTE — credencial expuesta detectada. NUNCA incluye el valor del secreto."""
        target_channel = channel or self.default_channel

        pr_section = (
            f"\n*PR para remover del codigo:* <{pr_url}|Ver PR>"
            if pr_url
            else ""
        )

        blocks = [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": ":sos: SECRETO EXPUESTO DETECTADO",
                    "emoji": True,
                },
            },
            {
                "type": "section",
                "fields": [
                    {
                        "type": "mrkdwn",
                        "text": f"*Tipo de secreto:*\n`{secret_type}`",
                    },
                    {
                        "type": "mrkdwn",
                        "text": f"*Archivo afectado:*\n`{file_path}`",
                    },
                ],
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        ":rotating_light: *ROTAR INMEDIATAMENTE esta credencial.* "
                        "Considerar comprometida desde el momento de la exposicion."
                        f"{pr_section}"
                    ),
                },
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        ":warning: *El merge del PR de remediacion debe ser aprobado "
                        "por un ingeniero humano.*"
                    ),
                },
            },
        ]

        fallback_text = (
            f"URGENTE: Secreto tipo '{secret_type}' expuesto en {file_path}. "
            f"ROTAR INMEDIATAMENTE. Requiere merge humano."
        )
        return await self._send_message(
            channel=target_channel, text=fallback_text, blocks=blocks
        )

    async def send_retest_passed(
        self,
        finding_title: str,
        severity: str,
        pr_number: int,
        pr_url: str,
        channel: str = None,
    ) -> str:
        """Confirmacion de que la mitigacion paso el re-test."""
        target_channel = channel or self.default_channel

        severity_upper = severity.upper()
        severity_emoji = {
            "CRITICAL": ":red_circle:",
            "HIGH": ":orange_circle:",
            "MEDIUM": ":yellow_circle:",
            "LOW": ":large_blue_circle:",
        }.get(severity_upper, ":white_circle:")

        blocks = [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": ":white_check_mark: Mitigacion verificada — Re-test OK",
                    "emoji": True,
                },
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Hallazgo:*\n{finding_title}"},
                    {
                        "type": "mrkdwn",
                        "text": f"*Severidad:*\n{severity_emoji} {severity_upper}",
                    },
                ],
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        f"PR <{pr_url}|#{pr_number}> paso el re-test de seguridad. "
                        f"La vulnerabilidad ha sido mitigada correctamente."
                    ),
                },
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        ":reminder_ribbon: *Recuerda: el merge final debe ser aprobado "
                        "por un ingeniero humano.*"
                    ),
                },
            },
        ]

        fallback_text = (
            f"Re-test OK: hallazgo '{finding_title}' ({severity_upper}) mitigado. "
            f"PR #{pr_number} listo para merge humano."
        )
        return await self._send_message(
            channel=target_channel, text=fallback_text, blocks=blocks
        )

    async def send_approval_required(
        self, finding: dict, decision: dict, channel: str = None
    ) -> str:
        """Solicita aprobacion humana para remediaciones de hallazgos criticos."""
        target_channel = channel or self.default_channel

        title = finding.get("title", "Sin título")
        severity = finding.get("severity", "desconocida").upper()
        finding_id = finding.get("id", "")
        reason = decision.get("reason", "Requiere revision manual por politica de seguridad.")
        dashboard_url = getattr(settings, "DASHBOARD_URL", "https://secureguard.local")

        severity_emoji = {
            "CRITICAL": ":red_circle:",
            "HIGH": ":orange_circle:",
            "MEDIUM": ":yellow_circle:",
            "LOW": ":large_blue_circle:",
        }.get(severity, ":white_circle:")

        blocks = [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": ":raised_hand: Se requiere aprobacion humana",
                    "emoji": True,
                },
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Hallazgo:*\n{title}"},
                    {
                        "type": "mrkdwn",
                        "text": f"*Severidad:*\n{severity_emoji} {severity}",
                    },
                ],
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Razon de aprobacion requerida:*\n{reason}",
                },
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        f"<{dashboard_url}/findings/{finding_id}/approve|"
                        f":link: Ir al dashboard para aprobar o rechazar>"
                    ),
                },
            },
        ]

        fallback_text = (
            f"APROBACION REQUERIDA: hallazgo '{title}' ({severity}). "
            f"Razon: {reason}. Ver dashboard para decidir."
        )
        return await self._send_message(
            channel=target_channel, text=fallback_text, blocks=blocks
        )

    async def test_connection(self, channel: str = None) -> bool:
        """Envia mensaje de prueba y retorna True si la conexion es exitosa."""
        target_channel = channel or self.default_channel
        ts = await self._send_message(
            channel=target_channel,
            text="SecureGuard conectado correctamente.",
        )
        return ts != ""

    async def send_pending_notification(
        self, db: AsyncSession, notification_id: str
    ) -> None:
        """Busca una SlackNotification pendiente en DB, la envia y actualiza su estado."""
        from sqlalchemy import select

        result = await db.execute(
            select(SlackNotification).where(
                SlackNotification.id == notification_id
            )
        )
        notification: Optional[SlackNotification] = result.scalar_one_or_none()

        if notification is None:
            self.logger.warning(
                "notification_not_found", notification_id=notification_id
            )
            return

        ts = await self._send_message(
            channel=notification.channel,
            text=notification.message,
        )

        if ts:
            notification.status = NotificationStatus.SENT
            notification.sent_at = datetime.now(timezone.utc)
            notification.slack_ts = ts
        else:
            notification.status = NotificationStatus.FAILED
            notification.error = "No se pudo enviar el mensaje a Slack."

        await db.commit()

    # ------------------------------------------------------------------
    # Internal helper
    # ------------------------------------------------------------------

    async def _send_message(
        self,
        channel: str,
        text: str,
        blocks: list = None,
        attachments: list = None,
    ) -> str:
        """Envia un mensaje a Slack y retorna el ts o '' en caso de fallo."""
        if self.client is None:
            self.logger.warning(
                "slack_not_configured",
                channel=channel,
                message="Slack not configured — mensaje no enviado.",
            )
            return ""

        try:
            kwargs: dict = {"channel": channel, "text": text}
            if blocks:
                kwargs["blocks"] = blocks
            if attachments:
                kwargs["attachments"] = attachments

            response = await self.client.chat_postMessage(**kwargs)
            self.logger.info(
                "slack_message_sent",
                channel=channel,
                ts=response["ts"],
            )
            return response["ts"]

        except SlackApiError as exc:
            self.logger.error(
                "slack_api_error",
                channel=channel,
                error_response=exc.response,
            )
            return ""
