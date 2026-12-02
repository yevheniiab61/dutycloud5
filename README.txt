ЛР №5 DutyCloud: безпека API (CORS, Keycloak, JWT, scopes)

1. Розпакуйте архів у корінь проєкту ЛР3 (де docker-compose.yml).
2. python apply_lr5.py                 # підключає security.py до двох сервісів
3. У schedule-service вимкніть старий виклик identity /verify (HMAC-токени ЛР2), якщо він є.
4. docker compose down -v && docker compose up -d --build
   Keycloak: http://localhost:8180 (admin/admin), realm dutycloud створюється автоматично.
5. Тест без браузера:   python check_security.py
6. Вхід Auth Code Flow: python login_demo.py            (admin/admin123 або ivan/ivan123)
7. Вхід через GitHub:   GITHUB_CLIENT_ID=... GITHUB_CLIENT_SECRET=... bash keycloak/setup_github_idp.sh
                        python login_demo.py --idp github
   (callback у GitHub OAuth App: http://localhost:8180/realms/dutycloud/broker/github/endpoint)
Без Keycloak: python test_security_unit.py  (14 модульних перевірок)
Для старих демо ЛР3/ЛР4 (токени HMAC): AUTH_ENABLED=false у environment сервісів.
Codespaces у браузері: .env з KC_PUBLIC_URL=https://<назва>-8180.app.github.dev і додайте redirect URI для порту 3000 у клієнті dutycloud-web.
