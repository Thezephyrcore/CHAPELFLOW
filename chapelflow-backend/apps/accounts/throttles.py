import hashlib
import hmac

from django.conf import settings
from rest_framework.throttling import SimpleRateThrottle

from .validators import normalize_matric_no


class LoginIdentityThrottle(SimpleRateThrottle):
    """Limit each submitted identifier independently of shared campus IPs."""
    scope = "auth_login_identity"

    def get_cache_key(self, request, view):
        identifier = str(request.data.get("matric_no") or request.data.get("email") or "").strip()
        if "@" in identifier:
            identifier = identifier.lower()
        else:
            identifier = normalize_matric_no(identifier)
        if not identifier:
            identifier = self.get_ident(request)
        digest = hmac.new(settings.SECRET_KEY.encode(), identifier.encode(), hashlib.sha256).hexdigest()
        return self.cache_format % {"scope": self.scope, "ident": digest}
