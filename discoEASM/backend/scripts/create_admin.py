"""Create the first global administrator from explicit environment credentials."""
import os
from sqlalchemy import select
from app.core.security import hash_password
from app.db import SessionLocal
from app.models import User

def main():
    email = os.environ.get("BOOTSTRAP_ADMIN_EMAIL", "").strip().lower()
    password = os.environ.get("BOOTSTRAP_ADMIN_PASSWORD", "")
    if not email or not password:
        raise SystemExit("Set BOOTSTRAP_ADMIN_EMAIL and BOOTSTRAP_ADMIN_PASSWORD")
    db = SessionLocal()
    try:
        if db.scalar(select(User).where(User.role == "global_admin")):
            raise SystemExit("A global administrator already exists; refusing bootstrap")
        if db.scalar(select(User).where(User.email == email)):
            raise SystemExit("Email already exists")
        db.add(User(email=email, password_hash=hash_password(password), role="global_admin", group_id=None, is_active=True))
        db.commit()
        print(f"Global administrator created: {email}")
    finally:
        db.close()

if __name__ == "__main__":
    main()
