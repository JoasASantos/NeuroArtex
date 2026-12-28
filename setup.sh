#!/bin/bash
set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

NEUROARTEX_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_FILE="$NEUROARTEX_DIR/setup.log"

log() { echo -e "${CYAN}[NeuroArtex]${NC} $1"; echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1" >> "$LOG_FILE"; }
success() { echo -e "${GREEN}[✓]${NC} $1"; echo "[$(date '+%Y-%m-%d %H:%M:%S')] OK: $1" >> "$LOG_FILE"; }
warn() { echo -e "${YELLOW}[!]${NC} $1"; echo "[$(date '+%Y-%m-%d %H:%M:%S')] WARN: $1" >> "$LOG_FILE"; }
error() { echo -e "${RED}[✗]${NC} $1"; echo "[$(date '+%Y-%m-%d %H:%M:%S')] ERROR: $1" >> "$LOG_FILE"; }
header() { echo -e "\n${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"; echo -e "${BLUE}  $1${NC}"; echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}\n"; }

# Banner
echo -e "${CYAN}"
cat << 'BANNER'
  _   _                      _         _
 | \ | | ___ _   _ _ __ ___ / \   _ __| |_ _____  __
 |  \| |/ _ | | | | '__/ _ / _ \ | '__| __/ _ \ \/ /
 | |\  |  __| |_| | | | (_) _/ \_\| |  | ||  __/>  <
 |_| \_|\___|\__,_|_|  \___/_/   \_|_|   \__\___/_/\_\
BANNER
echo -e "  Autonomous Red Team & Penetration Testing Platform${NC}"
echo ""

# Detect OS
detect_os() {
    if [[ "$OSTYPE" == "linux-gnu"* ]]; then
        if [ -f /etc/debian_version ]; then
            OS="debian"
            PKG="apt-get"
        elif [ -f /etc/redhat-release ]; then
            OS="redhat"
            PKG="yum"
        elif [ -f /etc/alpine-release ]; then
            OS="alpine"
            PKG="apk"
        else
            OS="linux"
            PKG="apt-get"
        fi
    elif [[ "$OSTYPE" == "darwin"* ]]; then
        OS="macos"
        PKG="brew"
    else
        OS="unknown"
        PKG=""
    fi
    log "Detected OS: $OS (package manager: $PKG)"
}

# Check and install system dependency
check_install() {
    local name=$1
    local install_cmd=$2

    if command -v "$name" &>/dev/null; then
        success "$name is installed ($(which "$name"))"
        return 0
    else
        warn "$name not found, installing..."
        if eval "$install_cmd" >> "$LOG_FILE" 2>&1; then
            success "$name installed successfully"
            return 0
        else
            error "Failed to install $name. Check $LOG_FILE for details"
            return 1
        fi
    fi
}

# Auto-fix common errors
auto_fix() {
    local component=$1

    case "$component" in
        "go_mod")
            log "Auto-fixing Go module issues..."
            cd "$NEUROARTEX_DIR" && go mod tidy >> "$LOG_FILE" 2>&1
            ;;
        "npm")
            log "Auto-fixing npm issues..."
            cd "$NEUROARTEX_DIR/web" && rm -rf node_modules package-lock.json && npm install >> "$LOG_FILE" 2>&1
            ;;
        "postgres")
            log "Auto-fixing PostgreSQL connection..."
            if [[ "$OS" == "macos" ]]; then
                brew services restart postgresql@16 >> "$LOG_FILE" 2>&1 || true
            else
                systemctl restart postgresql >> "$LOG_FILE" 2>&1 || service postgresql restart >> "$LOG_FILE" 2>&1 || true
            fi
            ;;
        "permissions")
            log "Auto-fixing permissions..."
            chmod -R 755 "$NEUROARTEX_DIR" >> "$LOG_FILE" 2>&1
            ;;
        *)
            warn "No auto-fix available for $component"
            ;;
    esac
}

# ============================================
# PHASE 1: System Dependencies
# ============================================
install_system_deps() {
    header "Phase 1: System Dependencies"
    detect_os

    case "$OS" in
        "debian")
            sudo apt-get update -qq >> "$LOG_FILE" 2>&1
            check_install "git" "sudo apt-get install -y git"
            check_install "curl" "sudo apt-get install -y curl"
            check_install "wget" "sudo apt-get install -y wget"
            check_install "jq" "sudo apt-get install -y jq"
            check_install "unzip" "sudo apt-get install -y unzip"
            ;;
        "macos")
            check_install "git" "brew install git"
            check_install "curl" "brew install curl"
            check_install "wget" "brew install wget"
            check_install "jq" "brew install jq"
            ;;
        "alpine")
            sudo apk update >> "$LOG_FILE" 2>&1
            check_install "git" "sudo apk add git"
            check_install "curl" "sudo apk add curl"
            check_install "jq" "sudo apk add jq"
            ;;
    esac
}

# ============================================
# PHASE 2: Runtime Dependencies
# ============================================
install_runtimes() {
    header "Phase 2: Runtime Dependencies"

    # Go
    if ! command -v go &>/dev/null; then
        warn "Go not found, installing..."
        GO_VERSION="1.23.4"
        case "$OS" in
            "macos") check_install "go" "brew install go" ;;
            *)
                wget -q "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" -O /tmp/go.tar.gz
                sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf /tmp/go.tar.gz
                export PATH=$PATH:/usr/local/go/bin
                echo 'export PATH=$PATH:/usr/local/go/bin' >> ~/.bashrc
                rm /tmp/go.tar.gz
                ;;
        esac
    fi
    success "Go $(go version 2>/dev/null | awk '{print $3}' || echo 'not found')"

    # Node.js
    if ! command -v node &>/dev/null; then
        warn "Node.js not found, installing..."
        case "$OS" in
            "macos") check_install "node" "brew install node" ;;
            *) curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash - && sudo apt-get install -y nodejs ;;
        esac
    fi
    success "Node.js $(node --version 2>/dev/null || echo 'not found')"

    # Python 3
    if ! command -v python3 &>/dev/null; then
        warn "Python 3 not found, installing..."
        case "$OS" in
            "macos") check_install "python3" "brew install python@3.12" ;;
            "debian") check_install "python3" "sudo apt-get install -y python3 python3-pip python3-venv" ;;
            "alpine") check_install "python3" "sudo apk add python3 py3-pip" ;;
        esac
    fi
    success "Python $(python3 --version 2>/dev/null || echo 'not found')"

    # PostgreSQL
    if ! command -v psql &>/dev/null; then
        warn "PostgreSQL not found, installing..."
        case "$OS" in
            "macos") check_install "psql" "brew install postgresql@16 && brew services start postgresql@16" ;;
            "debian") check_install "psql" "sudo apt-get install -y postgresql postgresql-contrib && sudo systemctl start postgresql" ;;
            "alpine") check_install "psql" "sudo apk add postgresql postgresql-contrib && sudo rc-service postgresql start" ;;
        esac
    fi
    success "PostgreSQL $(psql --version 2>/dev/null | head -1 || echo 'not found')"
}

# ============================================
# PHASE 3: Pentest Tools
# ============================================
install_pentest_tools() {
    header "Phase 3: Pentest Tools (Optional)"

    echo -e "Install pentest tools? These are optional but enable full C2 operations."
    echo -e "  ${GREEN}1${NC}) Essential (nmap, sqlmap, nuclei, hydra)"
    echo -e "  ${GREEN}2${NC}) Full (+ radare2, frida, impacket, crackmapexec, bloodhound)"
    echo -e "  ${GREEN}3${NC}) Everything (+ masscan, gobuster, ffuf, amass, certipy, adb)"
    echo -e "  ${GREEN}0${NC}) Skip"
    read -r -p "Choice [1]: " TOOLS_CHOICE
    TOOLS_CHOICE=${TOOLS_CHOICE:-1}

    if [[ "$TOOLS_CHOICE" == "0" ]]; then
        warn "Skipping pentest tools installation"
        return
    fi

    # Essential
    if [[ "$TOOLS_CHOICE" -ge 1 ]]; then
        case "$OS" in
            "macos")
                check_install "nmap" "brew install nmap"
                check_install "sqlmap" "brew install sqlmap"
                check_install "hydra" "brew install hydra"
                ;;
            "debian")
                check_install "nmap" "sudo apt-get install -y nmap"
                check_install "sqlmap" "pip3 install sqlmap"
                check_install "hydra" "sudo apt-get install -y hydra"
                ;;
        esac
        check_install "nuclei" "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
    fi

    # Full
    if [[ "$TOOLS_CHOICE" -ge 2 ]]; then
        case "$OS" in
            "macos") check_install "radare2" "brew install radare2" ;;
            "debian") check_install "radare2" "sudo apt-get install -y radare2" ;;
        esac
        pip3 install frida-tools objection impacket crackmapexec bloodhound >> "$LOG_FILE" 2>&1 && success "Python pentest tools installed" || warn "Some Python tools failed"
    fi

    # Everything
    if [[ "$TOOLS_CHOICE" -ge 3 ]]; then
        case "$OS" in
            "macos")
                check_install "masscan" "brew install masscan"
                check_install "adb" "brew install android-platform-tools"
                ;;
            "debian")
                check_install "masscan" "sudo apt-get install -y masscan"
                check_install "adb" "sudo apt-get install -y android-tools-adb"
                ;;
        esac
        go install -v github.com/ffuf/ffuf/v2@latest >> "$LOG_FILE" 2>&1 && success "ffuf installed" || warn "ffuf failed"
        go install -v github.com/OJ/gobuster/v3@latest >> "$LOG_FILE" 2>&1 && success "gobuster installed" || warn "gobuster failed"
        go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest >> "$LOG_FILE" 2>&1 && success "subfinder installed" || warn "subfinder failed"
        go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest >> "$LOG_FILE" 2>&1 && success "httpx installed" || warn "httpx failed"
        pip3 install certipy-ad wfuzz >> "$LOG_FILE" 2>&1 && success "certipy & wfuzz installed" || warn "Some tools failed"
    fi
}

# ============================================
# PHASE 4: Backend Setup
# ============================================
setup_backend() {
    header "Phase 4: Backend Setup"

    cd "$NEUROARTEX_DIR"

    # Go modules
    log "Setting up Go modules..."
    if go mod tidy >> "$LOG_FILE" 2>&1; then
        success "Go modules ready"
    else
        warn "Go module issues detected, attempting auto-fix..."
        auto_fix "go_mod"
    fi

    # Build Go
    log "Building Go backend..."
    if go build ./... >> "$LOG_FILE" 2>&1; then
        success "Go backend compiles successfully"
    else
        error "Go build failed. Check $LOG_FILE"
    fi

    # Verify Python tools
    log "Verifying Python tools..."
    PYTHON_CHECK=$(python3 -I -c "
import sys; sys.path.insert(0, '$NEUROARTEX_DIR')
modules = []
try:
    from tools.radare2.client import Radare2Client; modules.append('radare2')
except: pass
try:
    from tools.frida.advanced import FridaAdvanced; modules.append('frida')
except: pass
try:
    from tools.browser.playwright_bridge import PlaywrightBridge; modules.append('playwright')
except: pass
try:
    from tools.browser.devtools import DevToolsClient; modules.append('devtools')
except: pass
try:
    from tools.adb.bridge import ADBBridge; modules.append('adb')
except: pass
try:
    from tools.network.scanner import NetworkScanner; modules.append('network')
except: pass
try:
    from tools.evasion.waf_bypass import WAFBypass; modules.append('waf_evasion')
except: pass
try:
    from tools.evasion.honeypot_detector import HoneypotDetector; modules.append('honeypot')
except: pass
try:
    from tools.http.client import HTTPToolkit; modules.append('http_toolkit')
except: pass
try:
    from c2.operations.engine import C2OperationsEngine; modules.append('c2_ops')
except: pass
print(f'{len(modules)}/10')
print(','.join(modules))
" 2>/dev/null)
    success "Python tools verified: $PYTHON_CHECK"

    # PostgreSQL setup
    log "Setting up database..."
    DB_NAME="${DB_NAME:-neuroartex}"

    if psql -lqt 2>/dev/null | grep -q "$DB_NAME"; then
        success "Database '$DB_NAME' exists"
    else
        log "Creating database..."
        if createdb "$DB_NAME" >> "$LOG_FILE" 2>&1; then
            success "Database '$DB_NAME' created"
        else
            warn "Could not create database (may need manual setup)"
        fi
    fi

    # Run migrations
    if [ -d "$NEUROARTEX_DIR/memory/migrations" ]; then
        log "Running database migrations..."
        for migration in "$NEUROARTEX_DIR"/memory/migrations/*.sql; do
            if [ -f "$migration" ]; then
                psql -d "$DB_NAME" -f "$migration" >> "$LOG_FILE" 2>&1 && \
                    success "Migration: $(basename "$migration")" || \
                    warn "Migration may have already been applied: $(basename "$migration")"
            fi
        done
    fi
}

# ============================================
# PHASE 5: Frontend Setup
# ============================================
setup_frontend() {
    header "Phase 5: Frontend Setup"

    cd "$NEUROARTEX_DIR/web"

    log "Installing npm dependencies..."
    if npm install >> "$LOG_FILE" 2>&1; then
        success "npm dependencies installed"
    else
        warn "npm install failed, attempting auto-fix..."
        auto_fix "npm"
    fi

    log "Building frontend..."
    if npm run build >> "$LOG_FILE" 2>&1; then
        success "Frontend built successfully"
    else
        error "Frontend build failed. Check $LOG_FILE"
    fi
}

# ============================================
# PHASE 6: Configuration
# ============================================
setup_config() {
    header "Phase 6: Configuration"

    cd "$NEUROARTEX_DIR"

    if [ ! -f "config.json" ] && [ -f "config.example.json" ]; then
        cp config.example.json config.json
        success "Created config.json from example"
    elif [ -f "config.json" ]; then
        success "config.json already exists"
    fi

    # Create .env if not exists
    if [ ! -f ".env" ]; then
        cat > .env << 'ENVEOF'
# NeuroArtex Configuration
DB_HOST=localhost
DB_PORT=5432
DB_NAME=neuroartex
DB_USER=neuroartex
DB_PASS=neuroartex

# Frontend
NEXT_PUBLIC_MOCK=0
NEXT_PUBLIC_API_URL=http://localhost:8080

# AI Models (configure at least one)
# OPENAI_API_KEY=
# ANTHROPIC_API_KEY=
# GOOGLE_AI_KEY=

# C2 Connections (optional)
# CS_API_TOKEN=
# SLIVER_CONFIG=
# MSF_API_TOKEN=
ENVEOF
        success "Created .env file (configure your API keys)"
    fi
}

# ============================================
# PHASE 7: Verification
# ============================================
verify_installation() {
    header "Phase 7: Verification"

    PASS=0
    FAIL=0

    verify() {
        if eval "$2" >> "$LOG_FILE" 2>&1; then
            success "$1"
            PASS=$((PASS + 1))
        else
            error "$1"
            FAIL=$((FAIL + 1))
        fi
    }

    verify "Go compiles" "cd '$NEUROARTEX_DIR' && go build ./..."
    verify "Python tools import" "python3 -I -c \"import sys; sys.path.insert(0,'$NEUROARTEX_DIR'); from tools.radare2.client import Radare2Client\""
    verify "Frontend builds" "cd '$NEUROARTEX_DIR/web' && npm run build"
    verify "Config exists" "test -f '$NEUROARTEX_DIR/config.json'"
    verify "Skills exist" "test -d '$NEUROARTEX_DIR/skills' && ls '$NEUROARTEX_DIR'/skills/*.md >/dev/null 2>&1"
    verify "MCP configs exist" "test -d '$NEUROARTEX_DIR/mcp/configs' && ls '$NEUROARTEX_DIR'/mcp/configs/*.json >/dev/null 2>&1"
    verify "Agents exist" "test -d '$NEUROARTEX_DIR/agents_md'"

    echo ""
    header "Setup Complete"
    echo -e "  ${GREEN}Passed: $PASS${NC}  ${RED}Failed: $FAIL${NC}"
    echo ""
    echo -e "  Start the platform:"
    echo -e "    ${CYAN}cd $NEUROARTEX_DIR${NC}"
    echo -e "    ${CYAN}go run cmd/server/main.go${NC}        # Backend"
    echo -e "    ${CYAN}cd web && npm run dev${NC}             # Frontend"
    echo ""
    echo -e "  Or with Docker:"
    echo -e "    ${CYAN}docker-compose -f docker-compose.neuroartex.yml up -d${NC}"
    echo ""
    echo -e "  Full log: ${YELLOW}$LOG_FILE${NC}"
    echo ""
}

# ============================================
# MAIN
# ============================================
main() {
    echo "" > "$LOG_FILE"
    log "NeuroArtex Setup starting..."
    log "Directory: $NEUROARTEX_DIR"

    install_system_deps
    install_runtimes
    install_pentest_tools
    setup_backend
    setup_frontend
    setup_config
    verify_installation
}

# Parse args
case "${1:-}" in
    --backend-only) install_system_deps; install_runtimes; setup_backend; setup_config ;;
    --frontend-only) setup_frontend ;;
    --tools-only) detect_os; install_pentest_tools ;;
    --verify) detect_os; verify_installation ;;
    *) main ;;
esac
