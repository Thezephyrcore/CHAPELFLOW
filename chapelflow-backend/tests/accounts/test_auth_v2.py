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
def test_registration_is_durable_and_outbox_retries(branch_a):
    from unittest.mock import patch
    from django.utils import timezone
    from apps.accounts.tasks import dispatch_pending_verification_emails

    response = APIClient().post("/api/v1/auth/register/", {
        "email": "NEW@example.org", "password": "StrongPass123!",
        "first_name": "Ada", "last_name": "Okafor", "community": "STAFF",
        "branch": str(branch_a.id),
    }, format="json")
    assert response.status_code == 201, response.data
    user = User.objects.get(email="new@example.org")
    assert not user.is_active and user.verification_pending
    assert user.verification_email_due_at is not None
    with patch("apps.accounts.tasks.send_mail", side_effect=ConnectionError("mail unavailable")):
        dispatch_pending_verification_emails()
    user.refresh_from_db()
    assert user.verification_email_due_at > timezone.now()
    User.objects.filter(pk=user.pk).update(verification_email_due_at=timezone.now())
    with patch("apps.accounts.tasks.send_mail", return_value=1) as send:
        dispatch_pending_verification_emails()
        dispatch_pending_verification_emails()
    assert send.call_count == 1
    user.refresh_from_db()
    assert user.verification_email_due_at is None and not user.is_active


@pytest.mark.django_db(transaction=True)
def test_postgres_simultaneous_refresh_has_exactly_one_winner():
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    from django.db import connection, connections

    if connection.vendor != "postgresql":
        pytest.skip("Requires PostgreSQL row locking")
    user = User.objects.create_user(email="concurrent@example.org", password="StrongPass123!")
    original = login(APIClient(), user.email)
    barrier = Barrier(2)
    def refresh():
        try:
            barrier.wait(timeout=10)
            return APIClient().post("/api/v1/auth/refresh/", {"refresh": original["refresh"]}, format="json").status_code
        finally:
            connections.close_all()
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(refresh) for _ in range(2)]
        assert sorted(f.result(timeout=20) for f in futures) == [200, 401]


@pytest.mark.django_db
def test_auth_metrics_are_super_admin_only(api_client, make_user):
    from django.core.cache import cache
    cache.clear()
    assert api_client.get("/api/v1/auth/admin/health/").status_code in (401, 403)
    api_client.force_authenticate(make_user(role="MEMBER", email="health-member@example.org"))
    assert api_client.get("/api/v1/auth/admin/health/").status_code == 403
    api_client.force_authenticate(make_user(role="SUPER_ADMIN", email="health-admin@example.org"))
    response = api_client.get("/api/v1/auth/admin/health/")
    assert response.status_code == 200
    assert "available" in response.data["data"]


def test_redis_metrics_record_actual_request():
    from django.conf import settings
    from django.test import RequestFactory
    from django.http import HttpResponse
    from common.middleware.auth_metrics import AuthMetricsMiddleware, auth_metrics_snapshot

    if not settings.REDIS_URL:
        pytest.skip("Requires a configured isolated Redis")
    before = auth_metrics_snapshot()
    assert before["available"]
    AuthMetricsMiddleware(lambda request: HttpResponse(status=201))(RequestFactory().post("/api/v1/auth/register/"))
    after = auth_metrics_snapshot()
    old = next(row for row in before["operations"] if row["operation"] == "register")
    new = next(row for row in after["operations"] if row["operation"] == "register")
    assert new["requests"] >= old["requests"] + 1
    assert new["success"] >= old["success"] + 1


@pytest.mark.django_db
def test_login_rate_limit_is_per_identifier_not_shared_campus_ip():
    client = APIClient()
    for _ in range(10):
        assert client.post("/api/v1/auth/login/", {"email": "limited@example.org", "password": "bad"}, format="json").status_code == 400
    assert client.post("/api/v1/auth/login/", {"email": "LIMITED@example.org", "password": "bad"}, format="json").status_code == 429
    user = User.objects.create_user(email="another@example.org", password="StrongPass123!")
    assert login(client, user.email)["access"]


@pytest.mark.django_db
@pytest.mark.parametrize("remember", [True, False])
def test_remember_me_cookie_policy_survives_refresh(remember):
    user = User.objects.create_user(email="remember@example.org", password="StrongPass123!")
    client = APIClient()
    response = client.post("/api/v1/auth/login/", {
        "email": "  REMEMBER@example.org  ", "password": "StrongPass123!", "remember_me": remember,
    }, format="json")
    assert response.status_code == 200, response.data
    for key in ("chapelflow_access", "chapelflow_refresh"):
        assert response.cookies[key]["httponly"]
        assert bool(response.cookies[key]["max-age"]) is remember
    refresh = response.data["data"]["refresh"]
    assert RefreshToken(refresh)["remember_me"] is remember
    rotated = client.post("/api/v1/auth/refresh/", {}, format="json", HTTP_X_CHAPELFLOW_CSRF=response.cookies["chapelflow_csrf"].value)
    assert rotated.status_code == 200, rotated.data
    assert bool(rotated.cookies["chapelflow_refresh"]["max-age"]) is remember
    assert RefreshToken(rotated.data["data"]["refresh"])["remember_me"] is remember


@pytest.mark.django_db
@override_settings(EMAIL_VERIFICATION_REQUIRED=False)
@pytest.mark.parametrize("community", ["STUDENT", "STAFF", "GUEST"])
def test_immediate_signup_login_preserves_exact_password_and_normalizes_identifiers(branch_a, community):
    client = APIClient()
    password = "  StrongPass123!  "
    payload = {
        "email": "New.Member@Example.org", "password": password,
        "first_name": "New", "last_name": "Member", "community": community,
        "branch": str(branch_a.id),
    }
    if community == "STUDENT":
        payload.update(matric_no="SWE/2026/777", academic_level="100")
    register = client.post("/api/v1/auth/register/", payload, format="json")
    assert register.status_code == 201, register.data
    user = User.objects.get(email="new.member@example.org")
    assert user.is_active and user.check_password(password)
    assert not user.check_password(password.strip())
    signin = client.post("/api/v1/auth/login/", {
        "email": " NEW.MEMBER@example.org ", "password": password, "remember_me": True,
    }, format="json")
    assert signin.status_code == 200, signin.data
    assert signin.data["data"]["user"]["id"] == str(user.id)
    if community == "STUDENT":
        matric = APIClient().post("/api/v1/auth/login/", {
            "matric_no": " swe/2026/777 ", "password": password,
        }, format="json")
        assert matric.status_code == 200, matric.data
