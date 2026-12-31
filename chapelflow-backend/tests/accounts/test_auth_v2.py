import pytest
from django.core.cache import cache
from django.test import override_settings
from rest_framework.test import APIClient
from rest_framework_simplejwt.tokens import RefreshToken

from apps.accounts.models import User


@pytest.fixture(autouse=True)
def clear_throttles():
    cache.clear()


def login(client, email):
    response = client.post("/api/v1/auth/login/", {
        "email": email, "password": "StrongPass123!",
    }, format="json")
    assert response.status_code == 200, response.data
    return response.data["data"]


def bearer(token):
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {token}")
    return client


@pytest.mark.django_db
def test_new_login_invalidates_previous_access_and_refresh():
    user = User.objects.create_user(email="student@example.org", password="StrongPass123!")
    old = login(APIClient(), user.email)
    latest = login(APIClient(), user.email)
    assert bearer(old["access"]).get("/api/v1/auth/me/").status_code == 401
    assert bearer(latest["access"]).get("/api/v1/auth/me/").status_code == 200
    response = APIClient().post("/api/v1/auth/refresh/", {"refresh": old["refresh"]}, format="json")
    assert response.status_code == 401


@pytest.mark.django_db
def test_rotation_preserves_session_but_rejects_refresh_replay():
    user = User.objects.create_user(email="rotation@example.org", password="StrongPass123!")
    original = login(APIClient(), user.email)
    response = APIClient().post("/api/v1/auth/refresh/", {"refresh": original["refresh"]}, format="json")
    assert response.status_code == 200, response.data
    rotated = response.data["data"]
    assert bearer(rotated["access"]).get("/api/v1/auth/me/").status_code == 200
    assert APIClient().post("/api/v1/auth/refresh/", {"refresh": original["refresh"]}, format="json").status_code == 401
    assert bearer(rotated["access"]).post("/api/v1/auth/logout/", {"refresh": rotated["refresh"]}, format="json").status_code == 200
    assert bearer(rotated["access"]).get("/api/v1/auth/me/").status_code == 401


@pytest.mark.django_db
def test_legacy_access_survives_until_first_new_login():
    user = User.objects.create_user(email="legacy@example.org", password="StrongPass123!")
    legacy = RefreshToken.for_user(user)
    assert bearer(str(legacy.access_token)).get("/api/v1/auth/me/").status_code == 200
    login(APIClient(), user.email)
    assert bearer(str(legacy.access_token)).get("/api/v1/auth/me/").status_code == 401


@pytest.mark.django_db(transaction=True)
@override_settings(EMAIL_VERIFICATION_REQUIRED=True, EMAIL_HOST="smtp.example.com", EMAIL_HOST_USER="verified@example.com", EMAIL_HOST_PASSWORD="test", FRONTEND_URL="https://chapelflow.example")
def test_registration_broker_failure_does_not_misreport_account_creation(branch_a):
    from unittest.mock import patch

    with patch("apps.accounts.tasks.send_registration_verification_email.delay", side_effect=ConnectionError("broker unavailable")):
        response = APIClient().post("/api/v1/auth/register/", {
            "email": "NEW@example.org", "password": "StrongPass123!",
            "first_name": "Ada", "last_name": "Okafor", "community": "STAFF",
            "branch": str(branch_a.id),
        }, format="json")
    assert response.status_code == 201, response.data
    assert not User.objects.get(email="new@example.org").is_active
