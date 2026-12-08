import uuid

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import File, FileShare, User


def get_accessible_file(
    db: Session,
    file_id: uuid.UUID,
    user: User,
    require_owner: bool = False,
) -> File:
    # Владелец может всё
    # получатель доступа может только читать
    record = db.get(File, file_id)
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")
    if record.owner_id == user.id:
        return record

    has_share = db.scalar(
        select(FileShare.id).where(
            FileShare.file_id == file_id,
            FileShare.user_id == user.id,
        )
    )
    if has_share is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")
    if require_owner:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the owner can do this",
        )
    return record
