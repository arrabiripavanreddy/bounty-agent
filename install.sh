#!/bin/bash
# install.sh — Install all agent dependencies (Kali Linux)
set -e

echo "================================================"
echo "  Bug Bounty Agent — Installer"
echo "================================================"

echo ""
echo "[1/4] Python dependencies..."
pip install requests pyyaml --break-system-packages -q

echo "[2/4] Go tools..."
which go >/dev/null 2>&1 || {
    echo "Go not found. Install it first:"
    echo "  sudo apt install golang-go"
    exit 1
}
export PATH=$PATH:$(go env GOPATH)/bin

go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest 2>/dev/null && echo "  subfinder OK" || echo "  subfinder SKIP (already installed?)"
go install github.com/projectdiscovery/httpx/cmd/httpx@latest 2>/dev/null && echo "  httpx OK" || echo "  httpx SKIP"
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest 2>/dev/null && echo "  nuclei OK" || echo "  nuclei SKIP"
go install github.com/lc/gau/v2/cmd/gau@latest 2>/dev/null && echo "  gau OK" || echo "  gau SKIP"

echo "[3/4] Nuclei templates..."
nuclei -update-templates -silent 2>/dev/null && echo "  templates updated" || echo "  templates SKIP"

echo "[4/4] ffuf + arjun (optional)..."
which ffuf >/dev/null 2>&1 && echo "  ffuf already installed" || {
    go install github.com/ffuf/ffuf/v2@latest 2>/dev/null && echo "  ffuf OK" || echo "  ffuf SKIP"
}
pip install arjun --break-system-packages -q 2>/dev/null && echo "  arjun OK" || echo "  arjun SKIP"

echo ""
echo "================================================"
echo "  Installation complete!"
echo ""
echo "  Next steps:"
echo "  1. Get free API key: https://openrouter.ai/keys"
echo "  2. export OPENROUTER_API_KEY=sk-or-v1-..."
echo "  3. Edit config.yaml with your target + scope"
echo "  4. python main.py --config config.yaml --dry-run"
echo "================================================"
