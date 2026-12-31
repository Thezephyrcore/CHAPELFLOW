import logging
import uuid

from django.db import transaction

from django.contrib.auth.tokens import default_token_generator
from django.utils.encoding import force_bytes
from django.utils.http import urlsafe_base64_encode

from .models import LoginHistory, User

security_logger = logging.getLogger("chapelflow.security")


def record_login(user, request, successful: bool, failure_reason: str = "", identifier_attempted: str = ""):
    ip = request.META.get("HTTP_X_FORWARDED_FOR", request.META.get("REMOTE_ADDR"))
    if ip and "," in ip:
        ip = ip.split(",")[0].strip()
    LoginHistory.objects.create(
        user=user if (user is not None and getattr(user, "pk", None)) else None,
        identifier_attempted="" if (user and getattr(user, "pk", None)) else identifier_attempted,
        ip_address=ip,
        user_agent=request.META.get("HTTP_USER_AGENT", "")[:255],
        successful=successful,
        failure_reason=failure_reason,
    )
    if successful:
        user.last_login_ip = ip
        user.save(update_fields=["last_login_ip"])
        security_logger.info("login_success user_id=%s role=%s", user.id, user.role)
        from apps.audit.services import write_audit_log
        from apps.audit.models import AuditAction
        write_audit_log(AuditAction.LOGIN, "accounts.User", user.id, user=user)
    else:
        # Keep identifiers in the access-controlled LoginHistory table only;
        # authentication logs are commonly exported to broader log services.
        security_logger.warning("login_failed reason=%s", failure_reason)


def generate_password_reset_token(user: User):
    uid = urlsafe_base64_encode(force_bytes(user.pk))
    token = default_token_generator.make_token(user)
    return uid, token


def user_requires_mfa(user: User) -> bool:
    from django.conf import settings
    return user.role in getattr(settings, "MFA_ENFORCED_ROLES", [])


def session_matches(user, token):
    """Existing sessions remain valid until the first Auth 2.0 login."""
    expected = str(user.auth_session_id) if user.auth_session_id else None
    return token.get("sid") == expected


def issue_session_tokens(user, remember_me=True):
    from rest_framework_simplejwt.tokens import RefreshToken

    refresh = RefreshToken.for_user(user)
    if user.auth_session_id:
        refresh["sid"] = str(user.auth_session_id)
    refresh["remember_me"] = bool(remember_me)
    refresh["role"] = user.role
    refresh["branch_id"] = str(user.branch_id) if user.branch_id else None
    refresh["refresh_jti"] = refresh["jti"]
    return {"access": str(refresh.access_token), "refresh": str(refresh)}


def start_session(user, remember_me=True):
    """Serialize login and refresh for one account across API workers."""
    with transaction.atomic():
        locked = User.objects.select_for_update().get(pk=user.pk)
        if not locked.is_active or locked.deleted_at or locked.password != user.password or locked.mfa_enabled != user.mfa_enabled:
            from rest_framework.exceptions import AuthenticationFailed
            raise AuthenticationFailed("Account changed. Please sign in again.")
        revoke_all_sessions(locked)
        locked.auth_session_id = uuid.uuid4()
        locked.save(update_fields=["auth_session_id"])
        return issue_session_tokens(locked, remember_me=remember_me)


def list_active_sessions(user: User):
    """
    Active sessions == unexpired, non-blacklisted refresh tokens
    (rest_framework_simplejwt.token_blacklist.OutstandingToken) issued to
    this user. A refresh token is the practical definition of "a logged
    in device" here since access tokens are short-lived and stateless.
    """
    from django.utils import timezone
    from rest_framework_simplejwt.token_blacklist.models import BlacklistedToken, OutstandingToken

    blacklisted_ids = BlacklistedToken.objects.filter(token__user=user).values_list("token_id", flat=True)
    return (
        OutstandingToken.objects.filter(user=user, expires_at__gt=timezone.now())
        .exclude(id__in=blacklisted_ids)
        .order_by("-created_at")
    )


def revoke_session(user: User, jti: str) -> bool:
    """Blacklist a single outstanding token by jti, scoped to `user` so a
    user can never revoke someone else's session by guessing a jti."""
    from rest_framework_simplejwt.token_blacklist.models import BlacklistedToken, OutstandingToken

    with transaction.atomic():
        locked = User.objects.select_for_update().get(pk=user.pk)
        token = OutstandingToken.objects.filter(user=locked, jti=jti).first()
        if not token:
            return False
        if locked.auth_session_id and list_active_sessions(locked).filter(pk=token.pk).exists():
            locked.auth_session_id = uuid.uuid4()
            locked.save(update_fields=["auth_session_id"])
        BlacklistedToken.objects.get_or_create(token=token)
        return True


def revoke_all_sessions(user: User, except_jti: str = None) -> int:
    """Blacklist every outstanding, non-expired token for `user`, optionally
    keeping the current session (except_jti) alive. Returns count revoked."""
    from rest_framework_simplejwt.token_blacklist.models import BlacklistedToken

    with transaction.atomic():
        locked = User.objects.select_for_update().get(pk=user.pk)
        sessions = list_active_sessions(locked)
        preserve_current = bool(except_jti and sessions.filter(jti=except_jti).exists())
        if not preserve_current and locked.auth_session_id:
            locked.auth_session_id = uuid.uuid4()
            locked.save(update_fields=["auth_session_id"])
        if preserve_current:
            sessions = sessions.exclude(jti=except_jti)
        tokens = [BlacklistedToken(token=token) for token in sessions]
        BlacklistedToken.objects.bulk_create(tokens, ignore_conflicts=True)
        return len(tokens)
