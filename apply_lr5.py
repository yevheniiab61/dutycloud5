"""Підключає security.py до schedule-service і notification-service (ЛР №5). Запуск з кореня проєкту: python apply_lr5.py
Робить: копіює security.py, додає залежності, виправляє COPY у Dockerfile, вставляє init_security у app.py (з резервною копією .bak)."""
import re
import shutil
import sys
from pathlib import Path

ROOT = Path.cwd()
SRC = Path(__file__).resolve().parent / "security.py"
SERVICES = {
    "schedule-service": 'init_security(app, "schedule-service", prefix="/api/schedule", admin_only_write=True)',
    "notification-service": 'init_security(app, "notification-service", prefix="/api/notifications")',
}
REQS = ["PyJWT[crypto]>=2.8", "flask-cors>=4.0"]

for name, call in SERVICES.items():
    d = ROOT / name
    if not d.is_dir():
        print(f"[!] немає каталогу {name} - запустіть скрипт із кореня проєкту"); sys.exit(1)
    if d.resolve() != SRC.parent.resolve():
        shutil.copy(SRC, d / "security.py")
    print(f"[{name}] security.py скопійовано")

    req = d / "requirements.txt"
    text = req.read_text(encoding="utf-8") if req.exists() else ""
    add = [r for r in REQS if r.split("[")[0].split(">")[0].lower() not in text.lower()]
    if add:
        req.write_text(text.rstrip("\n") + "\n" + "\n".join(add) + "\n", encoding="utf-8")
    print(f"[{name}] requirements.txt: додано {add or 'нічого (вже є)'}")

    df = d / "Dockerfile"
    dt = df.read_text(encoding="utf-8")
    if "security.py" in dt:
        print(f"[{name}] Dockerfile вже містить security.py")
    elif re.search(r"^COPY app\.py \.\s*$", dt, re.M):
        df.write_text(re.sub(r"^COPY app\.py \.\s*$", "COPY app.py security.py ./", dt, flags=re.M), encoding="utf-8")
        print(f"[{name}] Dockerfile: COPY app.py security.py ./")
    else:
        print(f"[!] [{name}] у Dockerfile не знайдено рядок 'COPY app.py .' - додайте 'COPY security.py .' вручну")

    app = d / "app.py"
    at = app.read_text(encoding="utf-8")
    if "init_security" in at:
        print(f"[{name}] app.py вже підключено"); continue
    m = re.search(r"^(app\s*=\s*Flask\(.*\)[ \t]*)$", at, re.M)
    if not m:
        print(f"[!] [{name}] у app.py не знайдено рядок 'app = Flask(...)'. Додайте вручну після нього:\n"
              f"    from security import init_security\n    {call}"); continue
    shutil.copy(app, d / "app.py.bak")
    ins = f"{m.group(1)}\nfrom security import init_security  # ЛР5: CORS + JWT + scopes\n{call}"
    app.write_text(at[:m.start()] + ins + at[m.end():], encoding="utf-8")
    print(f"[{name}] app.py: додано init_security (резервна копія app.py.bak)")

print("\nГотово. Далі: docker compose down -v && docker compose up -d --build")
print("Увага: у schedule-service видаліть/вимкніть старий виклик identity /verify (HMAC-токени ЛР2), якщо він є: тепер доступ перевіряє security.py.")
