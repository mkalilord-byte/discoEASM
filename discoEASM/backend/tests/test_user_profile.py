import pytest
from pydantic import ValidationError

from app.api.routes.profile import ProfileUpdate


def test_profile_accepts_optional_professional_fields():
    profile = ProfileUpdate(
        display_name="Ada Lovelace",
        company="Analytical Engines",
        job_title="Security Engineer",
        linkedin_url="https://www.linkedin.com/in/ada",
        website_url="https://example.com",
        bio="Security researcher",
    )
    assert profile.display_name == "Ada Lovelace"
    assert profile.company == "Analytical Engines"
    assert profile.linkedin_url == "https://www.linkedin.com/in/ada"


@pytest.mark.parametrize("field", ["avatar_url", "linkedin_url", "website_url"])
@pytest.mark.parametrize("url", ["http://example.com", "javascript:alert(1)", "not-a-url"])
def test_profile_rejects_non_https_urls(field, url):
    with pytest.raises(ValidationError):
        ProfileUpdate(**{field: url})


def test_profile_allows_clearing_optional_urls():
    profile = ProfileUpdate(avatar_url=None, linkedin_url="", website_url=None)
    assert profile.avatar_url is None
    assert profile.linkedin_url is None
    assert profile.website_url is None
