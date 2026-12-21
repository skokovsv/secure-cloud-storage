import os
import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated
from urllib.parse import quote

from fastapi import Depends, FastAPI, HTTPException, Request, UploadFile, status
from fastapi.responses import StreamingResponse
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from app.access import get_accessible_file
from app.admin import router as admin_router
from app.audit import record_event
from app.db import engine
from app.deps import CurrentUser, DbSession
from app.file_utils import (
    MAX_UPLOAD_BYTES,
    detect_content_type,
    extension_matches,
    safe_filename,
)
from app.models import DownloadLink, File, FileShare, User
from app.ratelimit import limit_download, limit_login, limit_register
from app.schemas import (
    FileOut,
    LinkCreate,
    LinkOut,
    ShareCreate,
    ShareOut,
    Token,
    UserCreate,
    UserOut,
)
from app.security import (
    create_access_token,
    hash_password,
    hash_token,
    new_link_token,
    verify_password,
)
from app.storage import S3_BUCKET, s3

app = FastAPI(title="Secure Cloud Storage")
app.include_router(admin_router)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/health/db")
def health_db():
    with engine.connect() as conn:
        conn.execute(text("SELECT 1"))
    return {"status": "ok"}


@app.get("/health/storage")
def health_storage():
    s3.head_bucket(Bucket=S3_BUCKET)
    return {"status": "ok"}


@app.post(
    "/register",
    response_model=UserOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(limit_register)],
)
def register(data: UserCreate, request: Request, db: DbSession):
    user = User(username=data.username, password_hash=hash_password(data.password))
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        record_event(db, "user.register", "failure", request=request, target=data.username)
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="Username already taken"
        ) from None
    record_event(db, "user.register", "success", request=request, user=user, target=data.username)
    db.refresh(user)
    return user


@app.post("/login", response_model=Token, dependencies=[Depends(limit_login)])
def login(
    form: Annotated[OAuth2PasswordRequestForm, Depends()],
    request: Request,
    db: DbSession,
):
    user = db.scalar(select(User).where(User.username == form.username))
    if user is None or not verify_password(form.password, user.password_hash):
        record_event(db, "user.login", "failure", request=request, user=user, target=form.username)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not user.is_active:
        record_event(db, "user.login", "blocked", request=request, user=user, target=form.username)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is disabled")
    record_event(db, "user.login", "success", request=request, user=user, target=form.username)
    return {"access_token": create_access_token(user.id), "token_type": "bearer"}


@app.get("/me", response_model=UserOut)
def me(current_user: CurrentUser):
    return current_user


@app.post("/files", response_model=FileOut, status_code=status.HTTP_201_CREATED)
def upload_file(
    file: UploadFile,
    request: Request,
    current_user: CurrentUser,
    db: DbSession,
):
    name = safe_filename(file.filename)

    file.file.seek(0, os.SEEK_END)
    size = file.file.tell()
    file.file.seek(0)
    if size > MAX_UPLOAD_BYTES:
        record_event(db, "file.upload", "rejected", request, current_user, name)
        raise HTTPException(status_code=413, detail="File is too large")

    header = file.file.read(16)
    file.file.seek(0)
    content_type = detect_content_type(header)
    if content_type is None or not extension_matches(name, content_type):
        record_event(db, "file.upload", "rejected", request, current_user, name)
        raise HTTPException(status_code=415, detail="Unsupported file type")

    file_id = uuid.uuid4()
    s3.upload_fileobj(file.file, S3_BUCKET, str(file_id), ExtraArgs={"ContentType": content_type})
    record = File(
        id=file_id,
        owner_id=current_user.id,
        original_name=name,
        content_type=content_type,
        size_bytes=size,
    )
    db.add(record)
    try:
        db.commit()
    except SQLAlchemyError:
        db.rollback()
        s3.delete_object(Bucket=S3_BUCKET, Key=str(file_id))
        raise
    record_event(db, "file.upload", "success", request, current_user, str(file_id))
    db.refresh(record)
    return record


@app.get("/files", response_model=list[FileOut])
def list_files(current_user: CurrentUser, db: DbSession):
    stmt = select(File).where(File.owner_id == current_user.id).order_by(File.created_at.desc())
    return db.scalars(stmt).all()


@app.get("/shared", response_model=list[FileOut])
def list_shared_with_me(current_user: CurrentUser, db: DbSession):
    stmt = (
        select(File)
        .join(FileShare, FileShare.file_id == File.id)
        .where(FileShare.user_id == current_user.id)
        .order_by(File.created_at.desc())
    )
    return db.scalars(stmt).all()


def file_response(record: File) -> StreamingResponse:
    obj = s3.get_object(Bucket=S3_BUCKET, Key=str(record.id))
    safe_name = quote(record.original_name, safe="")
    headers = {
        "Content-Disposition": f"attachment; filename*=UTF-8''{safe_name}",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
    }
    return StreamingResponse(
        obj["Body"].iter_chunks(chunk_size=65536),
        media_type=record.content_type,
        headers=headers,
    )


@app.get("/files/{file_id}")
def download_file(
    file_id: uuid.UUID,
    request: Request,
    current_user: CurrentUser,
    db: DbSession,
):
    record = get_accessible_file(db, file_id, current_user, request, "file.download")
    record_event(db, "file.download", "success", request, current_user, str(record.id))
    return file_response(record)


@app.delete("/files/{file_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_file(
    file_id: uuid.UUID,
    request: Request,
    current_user: CurrentUser,
    db: DbSession,
):
    record = get_accessible_file(
        db, file_id, current_user, request, "file.delete", require_owner=True
    )
    key = str(record.id)
    db.delete(record)
    db.commit()
    s3.delete_object(Bucket=S3_BUCKET, Key=key)
    record_event(db, "file.delete", "success", request, current_user, key)


@app.post(
    "/files/{file_id}/shares",
    response_model=ShareOut,
    status_code=status.HTTP_201_CREATED,
)
def share_file(
    file_id: uuid.UUID,
    data: ShareCreate,
    request: Request,
    current_user: CurrentUser,
    db: DbSession,
):
    get_accessible_file(db, file_id, current_user, request, "share.grant", require_owner=True)
    target = db.scalar(select(User).where(User.username == data.username))
    if target is None:
        raise HTTPException(status_code=404, detail="User not found")
    if target.id == current_user.id:
        raise HTTPException(status_code=400, detail="Cannot share a file with yourself")
    share = db.scalar(
        select(FileShare).where(
            FileShare.file_id == file_id,
            FileShare.user_id == target.id,
        )
    )
    if share is None:
        share = FileShare(file_id=file_id, user_id=target.id)
        db.add(share)
        db.commit()
        label = f"{file_id}:{target.username}"
        record_event(db, "share.grant", "success", request, current_user, label)
        db.refresh(share)
    return ShareOut(username=target.username, created_at=share.created_at)


@app.get("/files/{file_id}/shares", response_model=list[ShareOut])
def list_shares(
    file_id: uuid.UUID,
    request: Request,
    current_user: CurrentUser,
    db: DbSession,
):
    get_accessible_file(db, file_id, current_user, request, "share.list", require_owner=True)
    stmt = (
        select(User.username, FileShare.created_at)
        .join(FileShare, FileShare.user_id == User.id)
        .where(FileShare.file_id == file_id)
        .order_by(FileShare.created_at)
    )
    return [ShareOut(username=name, created_at=created) for name, created in db.execute(stmt)]


@app.delete("/files/{file_id}/shares/{username}", status_code=status.HTTP_204_NO_CONTENT)
def revoke_share(
    file_id: uuid.UUID,
    username: str,
    request: Request,
    current_user: CurrentUser,
    db: DbSession,
):
    get_accessible_file(db, file_id, current_user, request, "share.revoke", require_owner=True)
    share = db.scalar(
        select(FileShare)
        .join(User, User.id == FileShare.user_id)
        .where(FileShare.file_id == file_id, User.username == username)
    )
    if share is None:
        raise HTTPException(status_code=404, detail="Share not found")
    db.delete(share)
    db.commit()
    record_event(db, "share.revoke", "success", request, current_user, f"{file_id}:{username}")


@app.post(
    "/files/{file_id}/links",
    response_model=LinkOut,
    status_code=status.HTTP_201_CREATED,
)
def create_download_link(
    file_id: uuid.UUID,
    data: LinkCreate,
    request: Request,
    current_user: CurrentUser,
    db: DbSession,
):
    get_accessible_file(db, file_id, current_user, request, "link.create", require_owner=True)
    token = new_link_token()
    expires_at = datetime.now(UTC) + timedelta(minutes=data.expires_in_minutes)
    db.add(DownloadLink(file_id=file_id, token_hash=hash_token(token), expires_at=expires_at))
    db.commit()
    record_event(db, "link.create", "success", request, current_user, str(file_id))
    return LinkOut(url=f"/d/{token}", expires_at=expires_at)


@app.get("/d/{token}", dependencies=[Depends(limit_download)])
def download_by_link(token: str, request: Request, db: DbSession):
    link = db.scalar(select(DownloadLink).where(DownloadLink.token_hash == hash_token(token)))
    record = db.get(File, link.file_id) if link is not None else None
    if link is None or record is None or link.expires_at <= datetime.now(UTC):
        record_event(db, "link.download", "failure", request)
        raise HTTPException(status_code=404, detail="Link not found or expired")
    record_event(db, "link.download", "success", request, target=str(record.id))
    return file_response(record)
