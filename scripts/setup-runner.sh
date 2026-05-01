#!/bin/bash
# Mycelium — GitHub Actions self-hosted runner setup
# Run once after bootstrap-mac.sh. Downloads, registers, and installs the runner as a launchd service.
# Usage: bash scripts/setup-runner.sh <registration-token>
#
# Get your token at:
#   https://github.com/DevelopSolutionsLLC/mycelium/settings/actions/runners/new
#   Select macOS / ARM64 — copy the token from the "Configure" step.

set -euo pipefail

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
info() { echo -e "${GREEN}==>${NC} $1"; }
warn() { echo -e "${YELLOW}warn:${NC} $1"; }
die()  { echo -e "${RED}error:${NC} $1" >&2; exit 1; }

# ── Args ──────────────────────────────────────────────────────────────────────
[ "${1:-}" = "" ] && die "Usage: bash scripts/setup-runner.sh <registration-token>"
TOKEN="$1"

RUNNER_VERSION="2.323.0"
RUNNER_DIR="$HOME/actions-runner"
REPO="DevelopSolutionsLLC/mycelium"
RUNNER_NAME="mac-mini-$(hostname -s)"
RUNNER_LABELS="self-hosted,macOS,ARM64"
RUNNER_PLIST="$HOME/Library/LaunchAgents/com.github.actions.runner.plist"

# ── Download ──────────────────────────────────────────────────────────────────
if [ -d "$RUNNER_DIR" ] && [ -f "$RUNNER_DIR/run.sh" ]; then
  info "Runner already downloaded at $RUNNER_DIR"
else
  info "Downloading GitHub Actions runner v${RUNNER_VERSION} (ARM64)..."
  mkdir -p "$RUNNER_DIR"
  TARBALL="actions-runner-osx-arm64-${RUNNER_VERSION}.tar.gz"
  curl -fsSL \
    "https://github.com/actions/runner/releases/download/v${RUNNER_VERSION}/${TARBALL}" \
    -o "/tmp/${TARBALL}"
  tar xzf "/tmp/${TARBALL}" -C "$RUNNER_DIR"
  rm "/tmp/${TARBALL}"
  info "Runner extracted to $RUNNER_DIR"
fi

# ── Configure ─────────────────────────────────────────────────────────────────
if [ -f "$RUNNER_DIR/.runner" ]; then
  info "Runner already configured — skipping configure step"
  warn "To re-register, delete $RUNNER_DIR/.runner and re-run this script"
else
  info "Configuring runner for github.com/${REPO}..."
  cd "$RUNNER_DIR"
  ./config.sh \
    --url "https://github.com/${REPO}" \
    --token "$TOKEN" \
    --name "$RUNNER_NAME" \
    --labels "$RUNNER_LABELS" \
    --work "_work" \
    --unattended \
    --replace
  cd - > /dev/null
  info "Runner configured as: $RUNNER_NAME"
fi

# ── launchd service ───────────────────────────────────────────────────────────
if [ -f "$RUNNER_PLIST" ]; then
  info "Runner launchd agent already installed"
else
  info "Installing runner as a launchd service (auto-start on login)..."
  cat > "$RUNNER_PLIST" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.github.actions.runner</string>
  <key>ProgramArguments</key>
  <array>
    <string>${RUNNER_DIR}/run.sh</string>
  </array>
  <key>WorkingDirectory</key>
  <string>${RUNNER_DIR}</string>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>/tmp/github-runner.log</string>
  <key>StandardErrorPath</key>
  <string>/tmp/github-runner-error.log</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
    <key>HOME</key>
    <string>${HOME}</string>
  </dict>
</dict>
</plist>
EOF
  launchctl load "$RUNNER_PLIST"
  info "Runner launchd agent installed and started"
fi

# ── Verify ────────────────────────────────────────────────────────────────────
echo ""
info "Setup complete!"
echo ""
echo "Runner name:   $RUNNER_NAME"
echo "Runner labels: $RUNNER_LABELS"
echo "Runner dir:    $RUNNER_DIR"
echo "Log file:      /tmp/github-runner.log"
echo ""
echo "Check runner status:   launchctl list | grep actions"
echo "View runner logs:      tail -f /tmp/github-runner.log"
echo "Stop runner:           launchctl unload $RUNNER_PLIST"
echo "Start runner:          launchctl load $RUNNER_PLIST"
echo ""
echo "Your runner should appear online within a minute at:"
echo "  https://github.com/${REPO}/settings/actions/runners"
echo ""
