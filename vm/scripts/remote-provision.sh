#!/usr/bin/env bash
# remote-provision.sh — runs INSIDE the guest (invoked by provision.sh
# over SSH as ctfbuilder, with sudo). Native build: real Python3 +
# venv + Flask + lxml (for the XXE-vulnerable catalog sync) +
# Node/jsdom (for the review bot) + iputils-ping (for the command-
# injection diagnostic) + openssh-server, no Docker anywhere -- a
# direct translation of this same box's own docker/entrypoint.sh (see
# docker/). Idempotent.
#
# Flags are STATIC (same convention as every other VM-distributed
# box): derived once from a fixed release secret at provisioning time,
# baked into this image -- not per-deployment-secret like the Docker
# build. Reuses the box's own real flags/generate_flags.py verbatim
# (scp'd in by provision.sh), so there's exactly one place the HMAC
# formula lives, not two.
set -euo pipefail

: "${RELEASE_SECRET:?RELEASE_SECRET must be passed in (never hardcode it here -- this script is public)}"
export CTF_SECRET="$RELEASE_SECRET"
SVC_PASSWORD="Push2024!"  # fixed/narrative, matches the Docker build exactly
export SVC_PASSWORD

flag() { python3 /tmp/generate_flags.py "$1"; }

echo "[*] Initializing Palimpsest Retail -- Build Five (integrations push)..."

echo "== System packages: lxml (native, for the XXE catalog sync), ping, Node.js =="
sudo apt-get update -qq
sudo apt-get install -y -qq python3-lxml iputils-ping nodejs npm >/dev/null

echo "== Python venv + Flask (system-site-packages so it can see apt's lxml) =="
sudo python3 -m venv --system-site-packages /opt/venv
sudo /opt/venv/bin/pip install --quiet flask==3.0.3

echo "== The review bot's jsdom dependency =="
sudo mkdir -p /opt/bot
sudo cp /tmp/bot-src/package.json /tmp/bot-src/run_bot.js /opt/bot/
(cd /opt/bot && sudo npm install --omit=dev --silent)

echo "== 'sync_svc' Linux account: the SSH foothold =="
sudo id -u sync_svc >/dev/null 2>&1 || sudo useradd -m -s /bin/bash sync_svc
echo "sync_svc:${SVC_PASSWORD}" | sudo chpasswd

echo "== App source =="
sudo mkdir -p /opt/app/templates
sudo cp /tmp/app-src/app.py /opt/app/app.py
sudo cp /tmp/app-src/templates/*.html /opt/app/templates/
sudo cp /tmp/generate_flags.py /opt/generate_flags.py

echo "== Undocumented refresher: info disclosure straight into the IDOR (flag 1) =="
sudo mkdir -p /srv/archive
sudo tee /srv/archive/integrations_notes_draft.txt >/dev/null <<EOF
Build Five internal changelog draft (never meant to be public).
- Opened a bulk supplier catalog sync + a webhook verifier for
  third-party integrations partners
- Retired the old per-seller export search, replaced with per-account
  API under /api/integration-account/
- Internal ops account is still account id 2 on the new API -- same
  numbering as every relaunch before this one, nobody ever changes it
- Internal integrations control-plane now lives on loopback only
  (127.0.0.1:8600) -- never published past this host, by design
EOF
sudo chmod -R a+rX /srv/archive

echo "== sync_svc's home: SSH foothold (flag 7) + GTFOBins hint (flag 8) =="
HOME_DIR="/home/sync_svc"
echo "$(flag 7)" | sudo tee "$HOME_DIR/user.txt" >/dev/null

sudo tee "$HOME_DIR/notes.txt" >/dev/null <<EOF
To-do:
- Stop reusing the sync service password everywhere (yeah, right).
- Ops gave me passwordless sudo on 'tar' ages ago so I can grab a
  quick backup of the ops logs without bugging anyone for root.
  Never got around to asking for anything narrower.

Flag 8: $(flag 8)
EOF
sudo chown -R sync_svc:sync_svc "$HOME_DIR"
sudo chmod 600 "$HOME_DIR/user.txt"
sudo chmod 644 "$HOME_DIR/notes.txt"

echo "== Root-only log, reachable via the 'tar' GTFOBins trick (flag 9) =="
sudo tee /var/log/palimpsest_ops.log >/dev/null <<EOF
[ops] Build Five shipped the integrations push, same cut corners as before
[ops] sync_svc password unchanged since deployment

Flag 9: $(flag 9)
EOF
sudo chown root:root /var/log/palimpsest_ops.log
sudo chmod 600 /var/log/palimpsest_ops.log

echo "== sudoers: sync_svc may run 'tar' as root, no password =="
sudo tee /etc/sudoers.d/sync_svc >/dev/null <<'EOF'
sync_svc ALL=(ALL) NOPASSWD: /usr/bin/tar
EOF
sudo chmod 440 /etc/sudoers.d/sync_svc

echo "== Final root flag (flag 10) =="
echo "$(flag 10)" | sudo tee /root/root.txt >/dev/null
sudo chmod 600 /root/root.txt

echo "== Enabling SSH password auth for sync_svc only (everyone else stays key-only) =="
sudo tee /etc/ssh/sshd_config.d/90-sync-svc-password-auth.conf >/dev/null <<'EOF'
Match User sync_svc
    PasswordAuthentication yes
EOF
sudo chmod 644 /etc/ssh/sshd_config.d/90-sync-svc-password-auth.conf
sudo sshd -t

echo "== Web app: systemd service =="
sudo tee /etc/systemd/system/palimpsest-web.service >/dev/null <<EOF
[Unit]
Description=Palimpsest Retail Build Five web app
After=network.target

[Service]
Environment=CTF_SECRET=$RELEASE_SECRET
Environment=SVC_PASSWORD=$SVC_PASSWORD
ExecStart=/opt/venv/bin/python3 /opt/app/app.py
WorkingDirectory=/opt/app
Restart=always

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now palimpsest-web.service

echo "== Restarting ssh to pick up the password-auth config =="
sudo pkill -9 -f 'sshd: /usr/sbin/sshd -D \[listener\]' 2>/dev/null || true
sleep 1
sudo systemctl restart ssh
sudo systemctl enable ssh

echo "Provisioning complete."
