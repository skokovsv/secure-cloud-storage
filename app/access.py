import uuid

from fastapi import HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import record_event
from app.models import File, FileShare, User


def _deny(
    db: Session,
    user: User,
    request: Request,
    action: str,
    file_id: uuid.UUID,
    status_code: int,
    detail: str,
) -> HTTPException:
    record_event(db, action, "denied", request, user, str(file_id))
    return HTTPException(status_code=status_code, detail=detail)


def get_accessible_file(
    db: Session,
    file_id: uuid.UUID,
    user: User,
    request: Request,
    action: str,
    require_owner: bool = False,
) -> File:
    """Возвращает файл, только если у пользователя есть к нему доступ.

    Владелец может всё. Получатель общего доступа может только читать.
    Остальным файл «не виден»: ответ неотличим от ответа про несуществующий файл.
    Каждый отказ записывается в журнал.
    """
    not_found = status.HTTP_404_NOT_FOUND
    record = db.get(File, file_id)
    if record is None:
        raise _deny(db, user, request, action, file_id, not_found, "File not found")
    if record.owner_id == user.id:
        return record

    has_share = db.scalar(
        select(FileShare.id).where(
            FileShare.file_id == file_id,
            FileShare.user_id == user.id,
        )
    )
    if has_share is None:
        raise _deny(db, user, request, action, file_id, not_found, "File not found")
    if require_owner:
        forbidden = status.HTTP_403_FORBIDDEN
        raise _deny(db, user, request, action, file_id, forbidden, "Only the owner can do this")
    return record
