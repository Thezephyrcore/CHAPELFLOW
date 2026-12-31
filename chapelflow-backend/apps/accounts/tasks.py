from celery import shared_task
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.mail import send_mail
from urllib.parse import quote


@shared_task(bind=True, max_retries=3, default_retry_delay=60)
def send_registration_verification_email(self, user_id, token):
    user = get_user_model().objects.filter(pk=user_id, is_active=False, deleted_at__isnull=True, verification_pending=True).first()
    if not user or not user.email:
        return
    link = f"{settings.FRONTEND_URL.rstrip('/')}/verify-email?token={quote(token)}"
    try:
        send_mail("Verify your ChapelFlow email", f"Open this link within 24 hours to verify your account:\n\n{link}", settings.DEFAULT_FROM_EMAIL, [user.email], fail_silently=False)
    except Exception as exc:
        raise self.retry(exc=exc)


@shared_task(ignore_result=True)
def dispatch_pending_verification_emails():
    """Durable at-least-once outbox: database state survives broker failure.

    Lease each row before sending outside the transaction; a crashed worker
    leaves a retryable row. No account is activated by email delivery.
    """
    from datetime import timedelta
    from django.core import signing
    from django.db import transaction
    from django.utils import timezone
    import logging

    if not settings.EMAIL_VERIFICATION_REQUIRED:
        return
    if not (settings.EMAIL_HOST and settings.EMAIL_HOST_USER and settings.EMAIL_HOST_PASSWORD and settings.FRONTEND_URL):
        return
    User = get_user_model()
    now = timezone.now()
    ids = list(User.objects.filter(
        is_active=False, deleted_at__isnull=True, verification_pending=True,
        verification_email_due_at__lte=now,
    ).order_by("verification_email_due_at").values_list("pk", flat=True)[:50])
    for pk in ids:
        with transaction.atomic():
            user = User.objects.select_for_update().filter(
                pk=pk, is_active=False, deleted_at__isnull=True, verification_pending=True,
                verification_email_due_at__lte=timezone.now(),
            ).first()
            if not user:
                continue
            lease = timezone.now() + timedelta(minutes=5)
            user.verification_email_due_at = lease
            user.save(update_fields=["verification_email_due_at"])
        try:
            token = signing.dumps({"id": str(user.pk), "email": user.email}, salt="chapelflow-email-verification")
            link = f"{settings.FRONTEND_URL.rstrip('/')}/verify-email?token={quote(token)}"
            sent = send_mail("Verify your ChapelFlow email", f"Open this link within 24 hours to verify your account:\n\n{link}", settings.DEFAULT_FROM_EMAIL, [user.email], fail_silently=False)
            if sent != 1:
                raise RuntimeError("Verification email delivery not confirmed")
        except Exception:
            # Lease is retained; Celery beat retries when it expires.
            logging.getLogger("chapelflow.security").warning("verification_delivery_failed")
        else:
            User.objects.filter(pk=pk, verification_pending=True, verification_email_due_at=lease).update(verification_email_due_at=None)
