"""Автоматична перевірка ЛР №5: CORS, JWT, scopes, ролі, aud, rate limit (запуск після docker compose up).

python check_security.py
Токени береться через клієнт dutycloud-test (password grant, лише для тестів).
"""
import concurrent.futures as cf
import os
import sys

import requests

KC = os.getenv("KC_PUBLIC_URL", "http://localhost:8180").rstrip("/")
GW = os.getenv("GATEWAY", "http://localhost:8000").rstrip("/")
TOKEN_URL = f"{KC}/realms/dutycloud/protocol/openid-connect/token"
ORIGIN = "https://cad.kpi.ua"


def get_token(user, password, scope):
    r = requests.post(TOKEN_URL, data={"grant_type": "password", "client_id": "dutycloud-test", "username": user,
                                       "password": password, "scope": scope}, timeout=10)
    if r.status_code != 200:
        sys.exit(f"Не вдалось отримати токен для {user}: {r.status_code} {r.text}")
    return r.json()["access_token"]


def h(t):
    return {"Authorization": f"Bearer {t}"} if t else {}


ADMIN_ALL = get_token("admin", "admin123", "openid schedule:read schedule:write notification:read")
IVAN_RW = get_token("ivan", "ivan123", "openid schedule:read schedule:write")
IVAN_R = get_token("ivan", "ivan123", "openid schedule:read")
ADMIN_NOTIF = get_token("admin", "admin123", "openid notification:read")
ADMIN_SCHED_R = get_token("admin", "admin123", "openid schedule:read")

S, N = "/api/schedule", "/api/notifications"
rows = []


def check(name, status, expected):
    ok = status in expected if isinstance(expected, (set, tuple, list)) else status == expected
    rows.append((ok, name, status, expected))


def req(method, path, token=None, **kw):
    return requests.request(method, f"{GW}{path}", headers={**h(token), **kw.pop("headers", {})}, timeout=10, **kw)


# --- JWT: автентифікація
check("1. без токена -> 401", req("GET", f"{S}/sagas").status_code, 401)
check("2. підроблений токен -> 401", req("GET", f"{S}/sagas", "abc.def.ghi").status_code, 401)
check("3. публічний /health без токена -> 200", req("GET", f"{S}/health").status_code, 200)
# --- scopes
check("4. admin + schedule:read, GET sagas -> 200", req("GET", f"{S}/sagas", ADMIN_ALL).status_code, 200)
check("5. admin + notification:read, GET inbox -> 200", req("GET", f"{N}/inbox", ADMIN_ALL).status_code, 200)
check("6. ivan зі scope schedule:read, POST -> 403 (немає schedule:write)", req("POST", f"{S}/schedules", IVAN_R, json={}).status_code, 403)
# --- ролі (другий рівень)
check("7. ivan (participant) зі schedule:write, POST -> 403 (не admin)", req("POST", f"{S}/schedules", IVAN_RW, json={}).status_code, 403)
check("8. admin зі schedule:write, POST -> доступ дозволено (не 401/403)",
      req("POST", f"{S}/schedules", ADMIN_ALL, json={"name": "ЛР5"}).status_code not in (401, 403), True)
# --- audience (Zero Trust: токен прив'язаний до сервісу)
check("9. токен для notification-service на schedule-service -> 401 (aud)", req("GET", f"{S}/sagas", ADMIN_NOTIF).status_code, 401)
check("10. токен для schedule-service на notification-service -> 401 (aud)", req("GET", f"{N}/inbox", ADMIN_SCHED_R).status_code, 401)
# --- CORS
pre = req("OPTIONS", f"{S}/sagas", headers={"Origin": ORIGIN, "Access-Control-Request-Method": "GET",
                                           "Access-Control-Request-Headers": "authorization"})
check("11. preflight з cad.kpi.ua -> 200/204", pre.status_code, (200, 204))
check("12. Access-Control-Allow-Origin = cad.kpi.ua (шлюз не перезаписав)", pre.headers.get("Access-Control-Allow-Origin"), ORIGIN)
check("13. Access-Control-Allow-Headers містить authorization", "authorization" in pre.headers.get("Access-Control-Allow-Headers", "").lower(), True)
evil = req("OPTIONS", f"{S}/sagas", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET"})
check("14. чужий Origin не отримує Allow-Origin", "Access-Control-Allow-Origin" in evil.headers, False)
real = req("GET", f"{S}/sagas", ADMIN_ALL, headers={"Origin": ORIGIN})
check("15. GET з Origin cad.kpi.ua -> заголовок CORS у відповіді", real.headers.get("Access-Control-Allow-Origin"), ORIGIN)


# --- rate limiting (Traefik)
def hit(_):
    return requests.get(f"{GW}{S}/health", timeout=10).status_code


with cf.ThreadPoolExecutor(30) as ex:
    codes = list(ex.map(hit, range(300)))
check(f"16. rate limit: серед 300 швидких запитів є 429 (429: {codes.count(429)})", 429 in codes, True)

print(f"{'':2} {'Перевірка':78} {'Отримано':>9}  Очікувано")
for ok, name, got, exp in rows:
    print(f"{'OK' if ok else '!!'} {name:78} {str(got):>9}  {exp}")
failed = [r for r in rows if not r[0]]
print(f"\nПройдено {len(rows) - len(failed)} з {len(rows)}")
sys.exit(1 if failed else 0)
