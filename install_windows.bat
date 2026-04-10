@echo off
REM ================================================
REM  Bug Bounty Agent — Windows Installer
REM  Run as Administrator in PowerShell or CMD
REM ================================================

echo.
echo ================================================
echo   Bug Bounty Agent - Windows Setup
echo ================================================
echo.

REM Check Python
python --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python not found.
    echo Download from: https://www.python.org/downloads/
    echo Make sure to check "Add Python to PATH" during install.
    pause
    exit /b 1
)
echo [OK] Python found

REM Install Python deps
echo.
echo [1/2] Installing Python dependencies...
pip install requests pyyaml
echo Done.

REM Check if tools folder exists
if not exist "tools-bin" mkdir tools-bin

echo.
echo [2/2] Download security tools for Windows
echo.
echo Please download these tools and place the .exe files in the tools-bin\ folder:
echo.
echo   subfinder.exe  ^> https://github.com/projectdiscovery/subfinder/releases
echo   httpx.exe      ^> https://github.com/projectdiscovery/httpx/releases
echo   nuclei.exe     ^> https://github.com/projectdiscovery/nuclei/releases
echo   ffuf.exe       ^> https://github.com/ffuf/ffuf/releases
echo   gau.exe        ^> https://github.com/lc/gau/releases
echo.
echo After placing the .exe files, add tools-bin\ to your PATH:
echo   setx PATH "%%PATH%%;%CD%\tools-bin"
echo.
echo ================================================
echo   Setup Notes
echo ================================================
echo.
echo 1. Get free OpenRouter API key: https://openrouter.ai/keys
echo.
echo 2. Set your key (run in PowerShell):
echo    $env:OPENROUTER_API_KEY = "sk-or-v1-..."
echo    [System.Environment]::SetEnvironmentVariable("OPENROUTER_API_KEY","sk-or-v1-...","User")
echo.
echo 3. Edit config.yaml with your target + scope
echo.
echo 4. Dry run (test without scanning):
echo    python main.py --config config.yaml --dry-run
echo.
echo 5. Run the agent:
echo    python main.py --config config.yaml
echo.
pause
