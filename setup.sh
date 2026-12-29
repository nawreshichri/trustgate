#!/bin/sh
set -eu
[ -f .env ] && { echo ".env existe deja"; exit 1; }
g() { openssl rand -hex 24; }
ACCESS_KEY=$(g); KC_CLIENT=$(g); KC_USER=$(g)
umask 077
cat > .env <<FIN
ACCESS_KEY=$ACCESS_KEY
DB_PASSWORD=$(g)
ESIM_DB_PASSWORD=$(g)
JWT_SECRET_KEY=$(g)
KEYCLOAK_ADMIN_PASSWORD=$(g)
KEYCLOAK_CLIENT_SECRET=$KC_CLIENT
KEYCLOAK_TESTUSER_PASSWORD=$KC_USER
VAULT_TOKEN=$(g)
GRAFANA_PASSWORD=$(g)
# optionnel
ABUSEIPDB_API_KEY=
VIRUSTOTAL_API_KEY=
INFURA_PROJECT_ID=
CONTRACT_ADDRESS=
DEPLOYER_ADDRESS=
PRIVATE_KEY=
FIN
sed -e "s/__KC_CLIENT__/$KC_CLIENT/" -e "s/__KC_USER__/$KC_USER/" esim/keycloak/realm.template.json > esim/keycloak/realm-export.json
chmod 644 esim/keycloak/realm-export.json
echo "OK. Chemin d'acces a ajouter apres l'adresse : /acces/$ACCESS_KEY"
