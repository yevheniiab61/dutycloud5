"""Модульні тести security.py без Keycloak: токени підписуються локальним RSA-ключем. Запуск: python test_security_unit.py"""
import time

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from flask import Flask, jsonify

import security

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER = rsa.generate_private_key(public_exponent=65537, key_size=2048)
security._signing_key = lambda token: KEY.public_key()


def make(scope, roles=("participant",), aud="schedule-service", exp=300, key=KEY, iss=None):
    now = int(time.time())
    return jwt.encode({"iss": iss or security.ISSUER, "aud": aud, "exp": now + exp, "iat": now, "sub": "u1",
                       "preferred_username": "tester", "scope": scope, "realm_access": {"roles": list(roles)}},
                      key, algorithm="RS256", headers={"kid": "k1"})


app = Flask(__name__)
security.init_security(app, "schedule-service", prefix="/api/schedule", admin_only_write=True)


@app.get("/api/schedule/health")
def health(): return jsonify(ok=True)


@app.get("/api/schedule/sagas")
def sagas(): return jsonify(items=[])


@app.post("/api/schedule/schedules")
def create(): return jsonify(id="1"), 201


c = app.test_client()
H = lambda t: {"Authorization": f"Bearer {t}"}
ORIGIN = "https://cad.kpi.ua"
cases = [
    ("публічний /health без токена", lambda: c.get("/api/schedule/health"), 200),
    ("без токена", lambda: c.get("/api/schedule/sagas"), 401),
    ("сміття замість токена", lambda: c.get("/api/schedule/sagas", headers=H("abc")), 401),
    ("прострочений токен", lambda: c.get("/api/schedule/sagas", headers=H(make("schedule:read", exp=-60))), 401),
    ("чужий підпис", lambda: c.get("/api/schedule/sagas", headers=H(make("schedule:read", key=OTHER))), 401),
    ("чужий issuer", lambda: c.get("/api/schedule/sagas", headers=H(make("schedule:read", iss="http://evil/realms/x"))), 401),
    ("токен для іншого сервісу (aud)", lambda: c.get("/api/schedule/sagas", headers=H(make("schedule:read", aud="notification-service"))), 401),
    ("GET зі scope schedule:read", lambda: c.get("/api/schedule/sagas", headers=H(make("schedule:read"))), 200),
    ("GET без потрібного scope", lambda: c.get("/api/schedule/sagas", headers=H(make("notification:read"))), 403),
    ("POST зі scope read", lambda: c.post("/api/schedule/schedules", headers=H(make("schedule:read", roles=("admin",)))), 403),
    ("POST зі scope write, але роль participant", lambda: c.post("/api/schedule/schedules", headers=H(make("schedule:read schedule:write"))), 403),
    ("POST зі scope write і роллю admin", lambda: c.post("/api/schedule/schedules", headers=H(make("schedule:write", roles=("admin",)))), 201),
    ("whoami", lambda: c.get("/api/schedule/whoami", headers=H(make("schedule:read"))), 200),
    ("preflight із cad.kpi.ua", lambda: c.options("/api/schedule/sagas", headers={"Origin": ORIGIN, "Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "authorization"}), 200),
]
fail = 0
for name, call, want in cases:
    got = call().status_code
    ok = got == want
    fail += not ok
    print(("PASS" if ok else "FAIL"), got, want, name)
r = c.options("/api/schedule/sagas", headers={"Origin": ORIGIN, "Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "authorization"})
assert r.headers.get("Access-Control-Allow-Origin") == ORIGIN, r.headers
r = c.options("/api/schedule/sagas", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET"})
assert "Access-Control-Allow-Origin" not in r.headers
r = c.get("/api/schedule/sagas", headers={"Origin": ORIGIN})  # 401, але CORS-заголовок є, браузер прочитає помилку
assert r.status_code == 401 and r.headers.get("Access-Control-Allow-Origin") == ORIGIN
print("CORS OK; помилок:", fail)
raise SystemExit(1 if fail else 0)
