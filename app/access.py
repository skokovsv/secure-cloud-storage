import uuid

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.models import File, User


def get_accessible_file(db: Session, file_id: uuid.UUID, user: User) -> File:
    """Возвращает файл, только если у пользователя есть к нему доступ."""
    record = db.get(File, file_id)
    if record is None or record.owner_id != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")
    return record
