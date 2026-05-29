"""
AuditService — Registro inmutable append-only de todas las acciones del sistema.
Esta tabla es append-only: no existen metodos de UPDATE ni DELETE.
"""

from __future__ import annotations

import csv
import io
import uuid
from datetime import datetime, timezone
from typing import Any, Optional
from uuid import UUID

import structlog
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import sanitize_text_for_output
from app.models.audit_log import AuditLog


class AuditService:
    """Registro append-only de auditoría. Nunca modifica ni elimina entradas existentes."""

    def __init__(self) -> None:
        self.logger = structlog.get_logger(service="audit")

    # ------------------------------------------------------------------
    # Write (append-only)
    # ------------------------------------------------------------------

    async def log(
        self,
        db: AsyncSession,
        action: str,
        resource_type: str,
        resource_id: str,
        agent_name: str = None,
        user_id: str = None,
        details: dict = None,
        ip_address: str = None,
        result: str = "success",
    ) -> AuditLog:
        """
        Registra una accion en el log de auditoria.

        El caller es responsable de hacer commit. Este metodo solo hace flush
        para asignar el ID antes de retornar.
        """
        sanitized_details = self._sanitize_details(details) if details else {}

        parsed_user_id: Optional[UUID] = None
        if user_id:
            try:
                parsed_user_id = UUID(user_id)
            except (ValueError, AttributeError):
                parsed_user_id = None

        entry = AuditLog(
            id=uuid.uuid4(),
            user_id=parsed_user_id,
            agent_name=agent_name,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            details=sanitized_details,
            ip_address=ip_address,
            result=result,
            timestamp=datetime.now(timezone.utc),
        )

        db.add(entry)
        await db.flush()  # no commit — el caller hace commit

        self.logger.info(
            "audit_logged",
            agent=agent_name,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            result=result,
        )
        return entry

    # ------------------------------------------------------------------
    # Read
    # ------------------------------------------------------------------

    async def get_logs(
        self,
        db: AsyncSession,
        filters: dict,
        page: int = 1,
        per_page: int = 50,
    ) -> dict:
        """Retorna logs paginados aplicando los filtros proporcionados."""
        query = select(AuditLog)
        query = self._apply_filters(query, filters)
        query = query.order_by(AuditLog.timestamp.desc())

        # Conteo total
        count_query = select(func.count()).select_from(query.subquery())
        total_result = await db.execute(count_query)
        total: int = total_result.scalar_one()

        # Paginacion
        offset = (page - 1) * per_page
        query = query.offset(offset).limit(per_page)
        result = await db.execute(query)
        items = result.scalars().all()

        return {
            "items": [log.to_dict() for log in items],
            "total": total,
            "page": page,
            "per_page": per_page,
        }

    async def export_csv(self, db: AsyncSession, filters: dict) -> str:
        """
        Exporta hasta 10 000 entradas de auditoria como CSV.
        Los campos sensibles en 'details' son enmascarados antes de exportar.
        """
        query = select(AuditLog)
        query = self._apply_filters(query, filters)
        query = query.order_by(AuditLog.timestamp.desc()).limit(10_000)

        result = await db.execute(query)
        logs = result.scalars().all()

        output = io.StringIO()
        writer = csv.writer(output, quoting=csv.QUOTE_ALL)
        writer.writerow(
            [
                "id",
                "timestamp",
                "agent_name",
                "user_id",
                "action",
                "resource_type",
                "resource_id",
                "result",
            ]
        )

        for log in logs:
            writer.writerow(
                [
                    str(log.id),
                    log.timestamp.isoformat() if log.timestamp else "",
                    log.agent_name or "",
                    str(log.user_id) if log.user_id else "",
                    log.action or "",
                    log.resource_type or "",
                    log.resource_id or "",
                    log.result or "",
                ]
            )

        return output.getvalue()

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _apply_filters(self, query, filters: dict):
        """Aplica filtros opcionales a la query de AuditLog."""
        if not filters:
            return query

        if filters.get("agent_name"):
            query = query.where(AuditLog.agent_name == filters["agent_name"])

        if filters.get("action"):
            query = query.where(
                AuditLog.action.ilike(f"%{filters['action']}%")
            )

        if filters.get("resource_type"):
            query = query.where(AuditLog.resource_type == filters["resource_type"])

        if filters.get("resource_id"):
            query = query.where(AuditLog.resource_id == filters["resource_id"])

        if filters.get("date_from"):
            query = query.where(AuditLog.timestamp >= filters["date_from"])

        if filters.get("date_to"):
            query = query.where(AuditLog.timestamp <= filters["date_to"])

        if filters.get("result"):
            query = query.where(AuditLog.result == filters["result"])

        return query

    def _sanitize_details(self, details: dict) -> dict:
        """
        Recorre recursivamente el dict y aplica sanitize_text_for_output
        a cada valor de tipo string para enmascarar patrones de secretos.
        """
        if not isinstance(details, dict):
            return details

        sanitized: dict = {}
        for key, value in details.items():
            if isinstance(value, str):
                sanitized[key] = sanitize_text_for_output(value)
            elif isinstance(value, dict):
                sanitized[key] = self._sanitize_details(value)
            elif isinstance(value, list):
                sanitized[key] = self._sanitize_list(value)
            else:
                sanitized[key] = value
        return sanitized

    def _sanitize_list(self, items: list) -> list:
        """Sanitiza recursivamente los elementos de una lista."""
        result = []
        for item in items:
            if isinstance(item, str):
                result.append(sanitize_text_for_output(item))
            elif isinstance(item, dict):
                result.append(self._sanitize_details(item))
            elif isinstance(item, list):
                result.append(self._sanitize_list(item))
            else:
                result.append(item)
        return result
