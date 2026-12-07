from urllib.parse import urlparse

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.orm import Session

from app.api.deps import current_user
from app.db import get_db
from app.models import User

router = APIRouter(prefix="/profile", tags=["profile"])


class ProfileUpdate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    display_name: str | None = Field(default=None, max_length=160)
    avatar_url: str | None = Field(default=None, max_length=2048)
    company_logo_url: str | None = Field(default=None, max_length=2048)
    include_logo_in_reports: bool = False
    company: str | None = Field(default=None, max_length=160)
    job_title: str | None = Field(default=None, max_length=160)
    linkedin_url: str | None = Field(default=None, max_length=2048)
    phone: str | None = Field(default=None, max_length=40)
    location: str | None = Field(default=None, max_length=160)
    bio: str | None = Field(default=None, max_length=1000)
    website_url: str | None = Field(default=None, max_length=2048)

    @field_validator("avatar_url", "company_logo_url", "linkedin_url", "website_url")
    @classmethod
    def validate_https_url(cls, value: str | None) -> str | None:
        if value in (None, ""):
            return None
        parsed = urlparse(value)
        if parsed.scheme != "https" or not parsed.netloc:
            raise ValueError("Only absolute HTTPS URLs are accepted")
        return value


def profile_payload(user: User) -> dict:
    return {
        "id": user.id,
        "email": user.email,
        "role": user.role,
        "group_id": user.group_id,
        "display_name": user.display_name,
        "avatar_url": user.avatar_url,
        "company_logo_url": user.company_logo_url,
        "include_logo_in_reports": user.include_logo_in_reports,
        "company": user.company,
        "job_title": user.job_title,
        "linkedin_url": user.linkedin_url,
        "phone": user.phone,
        "location": user.location,
        "bio": user.bio,
        "website_url": user.website_url,
    }


@router.get("/me")
def get_my_profile(user: User = Depends(current_user)):
    return profile_payload(user)


@router.patch("/me")
def update_my_profile(
    data: ProfileUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    for field, value in data.model_dump(exclude_unset=True).items():
        # Preserve False/0; normalize only empty strings to NULL.
        setattr(user, field, None if value == "" else value)
    db.add(user)
    db.commit()
    db.refresh(user)
    return profile_payload(user)
