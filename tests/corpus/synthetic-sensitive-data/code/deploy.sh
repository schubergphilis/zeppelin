#!/bin/bash
# Deploy script — maintained by Jan de Vries <jandevries@sampledatasettest-acmemail.nl>

set -euo pipefail

export DB_PASSWORD="xK9mP2nL5qR8vW"
export API_TOKEN="ghp_xK9mP2nL5qR8vWaBcDeFgHiJkLmNoPqRsTuV"

# Connect to production server
ssh deploy_user@10.2.3.4 "sudo systemctl restart app"

# Upload config
curl -H "Authorization: Bearer sk_live_XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX" \
     https://api.sampledatasettest-exampleco.nl/deploy

echo "Deploy complete. Contact pieter@sampledatasettest-exampleco.nl for issues."
