#!/bin/bash
# Mycelium — Mac Mini M2 bootstrap
# Run once on a fresh machine. Installs Homebrew, Go, Colima, and Docker.
# Usage: bash scripts/bootstrap-mac.sh

set -euo pipefail

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
info() { echo -e "${GREEN}==>${NC} $1"; }
warn() { echo -e "${YELLOW}warn:${NC} $1"; }

# ── Homebrew ──────────────────────────────────────────────────────────────────
if ! command -v brew &>/dev/null; then
  info "Installing Homebrew..."
  /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
  echo 'eval "$(/opt/homebrew/bin/brew shellenv)"' >> ~/.zprofile
  eval "$(/opt/homebrew/bin/brew shellenv)"
else
  info "Homebrew already installed"
fi

# ── Go ────────────────────────────────────────────────────────────────────────
if ! command -v go &>/dev/null; then
  info "Installing Go..."
  brew install go
else
  info "Go $(go version | awk '{print $3}') already installed"
fi

# ── Colima + Docker CLI ───────────────────────────────────────────────────────
if ! command -v colima &>/dev/null; then
  info "Installing Colima, Docker CLI, and Docker Compose..."
  brew install colima docker docker-compose
else
  info "Colima already installed"
fi

# ── Docker Compose plugin symlink ─────────────────────────────────────────────
COMPOSE_PLUGIN="$HOME/.docker/cli-plugins/docker-compose"
mkdir -p ~/.docker/cli-plugins
if [ ! -f "$COMPOSE_PLUGIN" ]; then
  info "Linking docker-compose plugin..."
  ln -sfn "$(brew --prefix)/opt/docker-compose/bin/docker-compose" "$COMPOSE_PLUGIN"
fi

# ── Start Colima (Apple Silicon optimised) ────────────────────────────────────
# Uses Apple's Virtualization.framework (vz) — faster and more native than QEMU.
# Rosetta layer handles any x86 images (e.g. older tool images) transparently.
# 8 CPU / 16 GB leaves 24 GB for macOS and the runner itself.
if ! colima status &>/dev/null 2>&1; then
  info "Starting Colima (aarch64, vz, 8 CPU, 16 GB, 60 GB disk)..."
  colima start \
    --arch aarch64 \
    --vm-type vz \
    --vz-rosetta \
    --cpu 8 \
    --memory 16 \
    --disk 60
else
  info "Colima is already running"
fi

# ── Disable system sleep ──────────────────────────────────────────────────────
info "Disabling system sleep..."
if sudo systemsetup -setcomputersleep Never 2>/dev/null; then
  info "Sleep disabled"
else
  warn "Could not disable sleep automatically."
  warn "Run manually: sudo systemsetup -setcomputersleep Never"
  warn "Or: System Settings → Energy → Prevent automatic sleeping"
fi

# ── Colima auto-start on login (launchd) ─────────────────────────────────────
COLIMA_PLIST="$HOME/Library/LaunchAgents/com.colima.default.plist"
if [ ! -f "$COLIMA_PLIST" ]; then
  info "Installing Colima launchd agent (auto-start on login)..."
  BREW_PREFIX="$(brew --prefix)"
  cat > "$COLIMA_PLIST" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.colima.default</string>
  <key>ProgramArguments</key>
  <array>
    <string>${BREW_PREFIX}/bin/colima</string>
    <string>start</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <false/>
  <key>StandardOutPath</key>
  <string>/tmp/colima.log</string>
  <key>StandardErrorPath</key>
  <string>/tmp/colima-error.log</string>
</dict>
</plist>
EOF
  launchctl load "$COLIMA_PLIST"
  info "Colima launchd agent installed"
else
  info "Colima launchd agent already installed"
fi

# ── Done ──────────────────────────────────────────────────────────────────────
echo ""
info "Bootstrap complete!"
echo ""
echo "Next: register the GitHub Actions runner."
echo ""
echo "  1. Go to: https://github.com/DevelopSolutionsLLC/mycelium/settings/actions/runners/new"
echo "  2. Select: macOS / ARM64"
echo "  3. Copy the token from the 'Configure' step"
echo "  4. Run: bash scripts/setup-runner.sh <token>"
echo ""
