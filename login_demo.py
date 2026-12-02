"""Authorization Code Grant + PKCE: вхід через Keycloak (або через GitHub: --idp github) і виклик захищених API.

Запуск: python login_demo.py [--idp github]
Змінні: KC_PUBLIC_URL (за замовчуванням http://localhost:8180), GATEWAY (http://localhost:8000)
"""
import argparse
import base64
import hashlib
import json
import os
import secrets
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlencode, urlparse

import requests

KC = os.getenv("KC_PUBLIC_URL", "http://localhost:8180").rstrip("/")
GATEWAY = os.getenv("GATEWAY", "http://localhost:8000").rstrip("/")
REALM = f"{KC}/realms/dutycloud/protocol/openid-connect"
CLIENT_ID = "dutycloud-web"
PORT = 3000
REDIRECT = os.getenv("REDIRECT_URI", f"http://localhost:{PORT}/callback")
SCOPES = "openid schedule:read schedule:write notification:read"


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def decode_payload(jwt_token):
    part = jwt_token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def wait_for_code(state):
    box = {}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            q = parse_qs(urlparse(self.path).query)
            if urlparse(self.path).path != "/callback":
                self.send_response(404); self.end_headers(); return
            box["code"], box["state"], box["error"] = q.get("code", [None])[0], q.get("state", [None])[0], q.get("error", [None])[0]
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write("<h2>Вхід виконано. Поверніться в термінал.</h2>".encode())

        def log_message(self, *a):
            pass

    srv = HTTPServer(("0.0.0.0", PORT), Handler)
    t = threading.Thread(target=srv.handle_request)
    t.start()
    t.join()
    srv.server_close()
    if box.get("error") or box.get("state") != state or not box.get("code"):
        sys.exit(f"Помилка авторизації: {box}")
    return box["code"]


def call(path, token):
    r = requests.get(f"{GATEWAY}{path}", headers={"Authorization": f"Bearer {token}"} if token else {}, timeout=10)
    try:
        body = r.json()
    except ValueError:
        body = r.text[:200]
    print(f"GET {path} [{'з токеном' if token else 'без токена'}] -> HTTP {r.status_code}")
    print(json.dumps(body, ensure_ascii=False, indent=2)[:700])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--idp", help="kc_idp_hint, наприклад github: одразу відкрити вхід через зовнішнього провайдера")
    args = ap.parse_args()

    verifier = b64(secrets.token_bytes(48))
    challenge = b64(hashlib.sha256(verifier.encode()).digest())
    state = secrets.token_urlsafe(16)
    params = {"client_id": CLIENT_ID, "response_type": "code", "scope": SCOPES, "redirect_uri": REDIRECT,
              "state": state, "code_challenge": challenge, "code_challenge_method": "S256"}
    if args.idp:
        params["kc_idp_hint"] = args.idp
    url = f"{REALM}/auth?{urlencode(params)}"
    print("1. Відкрийте посилання у браузері (спроба відкрити автоматично):\n", url, "\n")
    webbrowser.open(url)
    print(f"2. Очікую redirect на {REDIRECT} ...")
    code = wait_for_code(state)
    print("3. Отримано authorization code, обмінюю на токени (code_verifier підтверджує PKCE)")
    r = requests.post(f"{REALM}/token", data={"grant_type": "authorization_code", "client_id": CLIENT_ID, "code": code,
                                              "redirect_uri": REDIRECT, "code_verifier": verifier}, timeout=10)
    if r.status_code != 200:
        sys.exit(f"Обмін коду не вдався: {r.status_code} {r.text}")
    tokens = r.json()
    access = tokens["access_token"]
    claims = decode_payload(access)
    print("\n=== Access token (розшифровані claims) ===")
    for k in ("iss", "aud", "azp", "preferred_username", "scope", "exp"):
        print(f"  {k}: {claims.get(k)}")
    print("  roles:", claims.get("realm_access", {}).get("roles"))
    print("  id_token:", "є" if tokens.get("id_token") else "немає", "| refresh_token:", "є" if tokens.get("refresh_token") else "немає")

    print("\n=== Виклики API через шлюз ===")
    call("/api/schedule/sagas", None)
    call("/api/schedule/whoami", access)
    call("/api/schedule/sagas", access)
    call("/api/notifications/whoami", access)
    call("/api/notifications/inbox", access)


if __name__ == "__main__":
    main()
