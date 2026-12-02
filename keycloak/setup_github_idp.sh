#!/usr/bin/env bash
# Підключає GitHub як зовнішній identity provider у realm dutycloud ("Login with GitHub").
# 1) GitHub -> Settings -> Developer settings -> OAuth Apps -> New OAuth App
#    Homepage URL: http://localhost:8180
#    Authorization callback URL: http://localhost:8180/realms/dutycloud/broker/github/endpoint
# 2) Запуск (з кореня проєкту, коли keycloak уже працює):
#    GITHUB_CLIENT_ID=... GITHUB_CLIENT_SECRET=... bash keycloak/setup_github_idp.sh
set -euo pipefail
: "${GITHUB_CLIENT_ID:?потрібна змінна GITHUB_CLIENT_ID}"
: "${GITHUB_CLIENT_SECRET:?потрібна змінна GITHUB_CLIENT_SECRET}"
KCADM="docker compose exec -T keycloak /opt/keycloak/bin/kcadm.sh"
$KCADM config credentials --server http://localhost:8080 --realm master --user admin --password admin
if $KCADM get identity-provider/instances/github -r dutycloud >/dev/null 2>&1; then
  $KCADM update identity-provider/instances/github -r dutycloud -s enabled=true \
    -s config.clientId="$GITHUB_CLIENT_ID" -s config.clientSecret="$GITHUB_CLIENT_SECRET"
else
  $KCADM create identity-provider/instances -r dutycloud -s alias=github -s providerId=github -s enabled=true \
    -s trustEmail=true -s config.clientId="$GITHUB_CLIENT_ID" -s config.clientSecret="$GITHUB_CLIENT_SECRET" \
    -s config.syncMode=IMPORT
fi
echo "GitHub IdP підключено: на сторінці входу з'явилась кнопка GitHub"
