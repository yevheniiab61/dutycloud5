"""Безпека REST API DutyCloud (ЛР №5): CORS, перевірка JWT від Keycloak, scopes і ролі.

Підключення до сервісу (два рядки в app.py одразу після app = Flask(...)):
    from security import init_security
    init_security(app, "schedule-service", prefix="/api/schedule", admin_only_write=True)
"""
import logging
import os

import jwt  # PyJWT
from flask import g, jsonify, request
from flask_cors import CORS
from jwt import PyJWKClient
from jwt import exceptions as jwt_exc

# У старіших версіях PyJWT окремого винятку для збою з'єднання з JWKS немає: тоді він збігається з PyJWKClientError
_ConnErr = getattr(jwt_exc, "PyJWKClientConnectionError", jwt_exc.PyJWKClientError)

log = logging.getLogger("security")

AUTH_ENABLED = os.getenv("AUTH_ENABLED", "true").lower() == "true"
ISSUER = os.getenv("TOKEN_ISSUER", "http://localhost:8180/realms/dutycloud")
JWKS_URL = os.getenv("JWKS_URL", "http://keycloak:8080/realms/dutycloud/protocol/openid-connect/certs")
CORS_ORIGINS = [o.strip() for o in os.getenv(
    "CORS_ORIGINS", "https://cad.kpi.ua,http://cad.kpi.ua,http://localhost:3000").split(",") if o.strip()]
PUBLIC_SUFFIXES = tuple(s.strip() for s in os.getenv("PUBLIC_SUFFIXES", "/health,/chain").split(",") if s.strip())
SAFE_METHODS = ("GET", "HEAD")

_jwks = None


def _signing_key(token):
    """Публічний ключ Keycloak за kid із заголовка токена (JWKS кешується)."""
    global _jwks
    if _jwks is None:
        _jwks = PyJWKClient(JWKS_URL, cache_keys=True, lifespan=3600, timeout=3)
    return _jwks.get_signing_key_from_jwt(token).key


def verify_token(token, audience):
    """Підпис RS256, термін дії, видавець (iss) і аудиторія (aud). Повертає claims або кидає виняток."""
    return jwt.decode(
        token, _signing_key(token), algorithms=["RS256"], audience=audience, issuer=ISSUER,
        leeway=5, options={"require": ["exp", "iss", "aud"]})


def _scopes(claims):
    return set((claims.get("scope") or "").split())


def _roles(claims):
    return set((claims.get("realm_access") or {}).get("roles", []))


def _deny(status, error, description, scope=None):
    resp = jsonify({"error": error, "error_description": description})
    resp.status_code = status
    if status == 401:
        resp.headers["WWW-Authenticate"] = f'Bearer error="{error}"'
    elif scope:
        resp.headers["WWW-Authenticate"] = f'Bearer error="{error}", scope="{scope}"'
    return resp


def init_security(app, service, prefix=None, admin_only_write=False):
    # 1. CORS засобами фреймворку: дозволені джерела, методи й заголовки. Preflight (OPTIONS) обробляє flask-cors.
    CORS(app, origins=CORS_ORIGINS, methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
         allow_headers=["Authorization", "Content-Type"], max_age=600, supports_credentials=False)

    # 2. Кожен запит (крім OPTIONS і публічних шляхів) проходить автентифікацію та авторизацію.
    @app.before_request
    def guard():
        if not AUTH_ENABLED or request.method == "OPTIONS":
            return None
        if request.path.rstrip("/").endswith(PUBLIC_SUFFIXES):
            return None
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return _deny(401, "unauthorized", "потрібен заголовок Authorization: Bearer <token>")
        try:
            claims = verify_token(header[7:].strip(), audience=service)
        except jwt.ExpiredSignatureError:
            return _deny(401, "invalid_token", "термін дії токена минув")
        except _ConnErr:
            log.error("Keycloak JWKS недоступний")
            return _deny(503, "auth_unavailable", "сервер автентифікації недоступний")
        except (jwt.InvalidTokenError, jwt_exc.PyJWKClientError) as e:
            log.warning("відхилено токен: %s", e)
            return _deny(401, "invalid_token", str(e))

        # Рівень 1: scope (що дозволено застосунку-клієнту)
        need = f"{service.replace('-service', '')}:{'read' if request.method in SAFE_METHODS else 'write'}"
        if need not in _scopes(claims):
            return _deny(403, "insufficient_scope", f"потрібен scope {need}", scope=need)
        # Рівень 2: роль користувача (хто саме виконує запит)
        if admin_only_write and request.method not in SAFE_METHODS and "admin" not in _roles(claims):
            return _deny(403, "forbidden", "змінювати дані може лише роль admin")
        g.claims = claims
        g.user = claims.get("preferred_username") or claims.get("sub")
        return None

    # 3. Службовий ендпоінт: показує, що сервіс бачить у токені.
    if prefix:
        @app.get(f"{prefix}/whoami", endpoint=f"whoami_{service}")
        def whoami():
            c = g.claims if hasattr(g, "claims") else {}
            return jsonify({"service": service, "user": getattr(g, "user", None), "roles": sorted(_roles(c)),
                            "scopes": sorted(_scopes(c)), "aud": c.get("aud"), "iss": c.get("iss"), "exp": c.get("exp")})
