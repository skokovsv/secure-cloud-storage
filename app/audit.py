import json
import logging
from datetime import UTC, datetime

from fastapi import Request
from sqlalchemy.orm import Session

from app.models import AuditEvent, User


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "time": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
        }
        payload.update(getattr(record, "fields", {}))
        return json.dumps(payload, ensure_ascii=False)


audit_logger = logging.getLogger("audit")
audit_logger.setLevel(logging.INFO)
audit_logger.propagate = False
if not audit_logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(JsonFormatter())
    audit_logger.addHandler(_handler)


def record_event(
    db: Session,
    event_type: str,
    result: str,
    request: Request | None = None,
    user: User | None = None,
    target: str | None = None,
) -> None:
    ip = request.client.host if request is not None and request.client else None
    target = target[:255] if target else None
    user_id = user.id if user is not None else None

    db.add(AuditEvent(event_type=event_type, result=result, user_id=user_id, ip=ip, target=target))
    db.commit()

    fields = {"event": event_type, "result": result, "user_id": user_id, "ip": ip, "target": target}
    audit_logger.info("audit", extra={"fields": fields})
