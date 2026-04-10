# setup_windows.ps1 — PowerShell setup for Bug Bounty Agent
# Run with: powershell -ExecutionPolicy Bypass -File setup_windows.ps1

Write-Host ""
Write-Host "================================================" -ForegroundColor Cyan
Write-Host "  Bug Bounty Agent — Windows PowerShell Setup" -ForegroundColor Cyan
Write-Host "================================================" -ForegroundColor Cyan
Write-Host ""

# Check Python
try {
    $pyver = python --version 2>&1
    Write-Host "[OK] $pyver" -ForegroundColor Green
} catch {
    Write-Host "[ERROR] Python not found. Install from https://python.org" -ForegroundColor Red
    exit 1
}

# Install Python deps
Write-Host ""
Write-Host "[1/3] Installing Python dependencies..." -ForegroundColor Yellow
pip install requests pyyaml

# Create tools-bin folder
$toolsDir = Join-Path $PSScriptRoot "tools-bin"
if (-not (Test-Path $toolsDir)) {
    New-Item -ItemType Directory -Path $toolsDir | Out-Null
}

# Download tools automatically using winget or direct download
Write-Host ""
Write-Host "[2/3] Downloading security tools..." -ForegroundColor Yellow

$tools = @(
    @{ name="nuclei";    url="https://github.com/projectdiscovery/nuclei/releases/latest/download/nuclei_windows_amd64.zip" },
    @{ name="subfinder"; url="https://github.com/projectdiscovery/subfinder/releases/latest/download/subfinder_windows_amd64.zip" },
    @{ name="httpx";     url="https://github.com/projectdiscovery/httpx/releases/latest/download/httpx_windows_amd64.zip" },
    @{ name="ffuf";      url="https://github.com/ffuf/ffuf/releases/latest/download/ffuf_2.1.0_windows_amd64.zip" }
)

foreach ($tool in $tools) {
    $zipPath = Join-Path $env:TEMP "$($tool.name).zip"
    Write-Host "  Downloading $($tool.name)..." -NoNewline
    try {
        Invoke-WebRequest -Uri $tool.url -OutFile $zipPath -UseBasicParsing -ErrorAction Stop
        Expand-Archive -Path $zipPath -DestinationPath $toolsDir -Force
        Remove-Item $zipPath
        Write-Host " OK" -ForegroundColor Green
    } catch {
        Write-Host " FAILED (download manually from GitHub releases)" -ForegroundColor Red
    }
}

# Add tools-bin to user PATH
Write-Host ""
Write-Host "[3/3] Adding tools-bin to PATH..." -ForegroundColor Yellow
$currentPath = [System.Environment]::GetEnvironmentVariable("PATH", "User")
if ($currentPath -notlike "*tools-bin*") {
    [System.Environment]::SetEnvironmentVariable("PATH", "$currentPath;$toolsDir", "User")
    Write-Host "  Added $toolsDir to PATH" -ForegroundColor Green
} else {
    Write-Host "  Already in PATH" -ForegroundColor Green
}

# Update Nuclei templates
Write-Host ""
Write-Host "Updating Nuclei templates (this takes a minute)..." -ForegroundColor Yellow
try {
    & "$toolsDir\nuclei.exe" -update-templates -silent
    Write-Host "  Templates updated" -ForegroundColor Green
} catch {
    Write-Host "  Nuclei template update skipped" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "================================================" -ForegroundColor Cyan
Write-Host "  Setup Complete!" -ForegroundColor Green
Write-Host "================================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Next steps:" -ForegroundColor Yellow
Write-Host ""
Write-Host "1. Get free API key: https://openrouter.ai/keys" -ForegroundColor White
Write-Host ""
Write-Host "2. Set your key (run in PowerShell):" -ForegroundColor White
Write-Host '   $env:OPENROUTER_API_KEY = "sk-or-v1-..."' -ForegroundColor Gray
Write-Host '   [System.Environment]::SetEnvironmentVariable("OPENROUTER_API_KEY","sk-or-v1-...","User")' -ForegroundColor Gray
Write-Host ""
Write-Host "3. Edit config.yaml with your target + scope" -ForegroundColor White
Write-Host ""
Write-Host "4. Test without scanning:" -ForegroundColor White
Write-Host "   python main.py --config config.yaml --dry-run" -ForegroundColor Gray
Write-Host ""
Write-Host "5. Run the agent:" -ForegroundColor White
Write-Host "   python main.py --config config.yaml" -ForegroundColor Gray
Write-Host ""
