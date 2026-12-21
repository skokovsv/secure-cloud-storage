import sys

from sqlalchemy import select

from app.audit import record_event
from app.db import SessionLocal
from app.models import User


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit("Использование: python -m app.make_admin <логин>")
    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.username == sys.argv[1]))
        if user is None:
            sys.exit("Пользователь не найден")
        user.is_admin = True
        db.commit()
        record_event(db, "admin.grant", "success", user=user, target="cli")
        print(f"{user.username} теперь администратор")


if __name__ == "__main__":
    main()
