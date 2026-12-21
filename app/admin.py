from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request
from sqlalchemy import select

from app.audit import record_event
from app.deps import CurrentAdmin, DbSession
from app.models import AuditEvent, File, User
from app.schemas import AdminFileOut, AdminUserOut, AuditEventOut

router = APIRouter(prefix="/admin", tags=["admin"])

Limit = Annotated[int, Query(ge=1, le=200)]


@router.get("/users", response_model=list[AdminUserOut])
def list_users(request: Request, admin: CurrentAdmin, db: DbSession, limit: Limit = 50):
    record_event(db, "admin.users_list", "success", request, admin)
    return db.scalars(select(User).order_by(User.id).limit(limit)).all()


def _set_active(user_id: int, active: bool, request: Request, admin: User, db: DbSession) -> User:
    if user_id == admin.id:
        raise HTTPException(status_code=400, detail="You cannot change your own status")
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    user.is_active = active
    db.commit()
    event = "admin.user_unblock" if active else "admin.user_block"
    record_event(db, event, "success", request, admin, str(user_id))
    return user


@router.post("/users/{user_id}/block", response_model=AdminUserOut)
def block_user(user_id: int, request: Request, admin: CurrentAdmin, db: DbSession):
    return _set_active(user_id, False, request, admin, db)


@router.post("/users/{user_id}/unblock", response_model=AdminUserOut)
def unblock_user(user_id: int, request: Request, admin: CurrentAdmin, db: DbSession):
    return _set_active(user_id, True, request, admin, db)


@router.get("/files", response_model=list[AdminFileOut])
def list_all_files(request: Request, admin: CurrentAdmin, db: DbSession, limit: Limit = 50):
    record_event(db, "admin.files_list", "success", request, admin)
    stmt = select(File).order_by(File.created_at.desc()).limit(limit)
    return db.scalars(stmt).all()


@router.get("/audit", response_model=list[AuditEventOut])
def view_audit(
    request: Request,
    admin: CurrentAdmin,
    db: DbSession,
    limit: Limit = 50,
    event_type: str | None = None,
    result: str | None = None,
    user_id: int | None = None,
):
    stmt = select(AuditEvent).order_by(AuditEvent.id.desc()).limit(limit)
    if event_type:
        stmt = stmt.where(AuditEvent.event_type == event_type)
    if result:
        stmt = stmt.where(AuditEvent.result == result)
    if user_id is not None:
        stmt = stmt.where(AuditEvent.user_id == user_id)
    events = [AuditEventOut.model_validate(e) for e in db.scalars(stmt).all()]
    record_event(db, "admin.audit_view", "success", request, admin)
    return events
