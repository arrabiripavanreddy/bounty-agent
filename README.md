# Bug Bounty Agent

AI-powered recon + scan agent for authorized bug bounty programs.
Uses **OpenRouter free models** — no credit card required.
Works on **Windows, Linux, and macOS**.

---

## Windows Setup (Recommended)

### Option A — PowerShell (auto-downloads tools)
```powershell
# Run PowerShell as Administrator
powershell -ExecutionPolicy Bypass -File setup_windows.ps1
```
This downloads nuclei, subfinder, httpx, ffuf automatically.

### Option B — Manual
1. Install Python from https://python.org (check "Add to PATH")
2. `pip install requests pyyaml`
3. Download `.exe` files and put them in `tools-bin\`:

| Tool | Download |
|------|----------|
| nuclei.exe | https://github.com/projectdiscovery/nuclei/releases |
| subfinder.exe | https://github.com/projectdiscovery/subfinder/releases |
| httpx.exe | https://github.com/projectdiscovery/httpx/releases |
| ffuf.exe | https://github.com/ffuf/ffuf/releases |
| gau.exe (optional) | https://github.com/lc/gau/releases |

4. Add `tools-bin\` to your PATH

---

## Linux / macOS Setup
```bash
bash install.sh
```

---

## Quick Start (all platforms)

### 1. Get free OpenRouter API key
https://openrouter.ai/keys — Sign up, click Create Key. Free, no card needed.

### 2. Set the key

**Windows PowerShell:**
```powershell
$env:OPENROUTER_API_KEY = "sk-or-v1-..."
# To persist across sessions:
[System.Environment]::SetEnvironmentVariable("OPENROUTER_API_KEY","sk-or-v1-...","User")
```

**Windows CMD:**
```cmd
set OPENROUTER_API_KEY=sk-or-v1-...
```

**Linux / macOS:**
```bash
export OPENROUTER_API_KEY=sk-or-v1-...
```

### 3. Configure your target
Edit `config.yaml` — copy scope directly from the bug bounty program page.

### 4. Dry run (no scanning)
```
python main.py --config config.yaml --dry-run
```

### 5. Run
```
python main.py --config config.yaml
```

---

## Pipeline

```
[1] Subdomain enum      subfinder.exe + crt.sh fallback (pure Python)
[2] HTTP probe          httpx.exe + requests fallback (pure Python)
[3] URL harvest         gau.exe + Wayback CDX fallback (pure Python)
[4] JS secrets          Pure Python — no extra tools needed
[5] Directory fuzz      ffuf.exe + requests fallback (pure Python)
[6] Param discovery     arjun (pip install arjun)
[7] Nuclei scan         nuclei.exe — 8000+ templates
[8] AI triage           OpenRouter free LLM (Qwen/DeepSeek/Llama)
[9] Report generation   Markdown reports ready for HackerOne/Bugcrowd
```

> Every tool has a **pure Python fallback** — the agent runs even if
> binaries are missing, just with reduced capability.

---

## Outputs

| File | Description |
|------|-------------|
| `reports\*.md` | One report per finding (severity >= min_severity) |
| `reports\js_secrets_*.md` | JS secrets needing manual review |
| `reports\idor_candidates_*.md` | Params to test manually for IDOR |
| `results_*.json` | Full structured results from all phases |
| `bounty_agent_*.log` | Timestamped run log |

---

## Legal

Only test programs where you have **explicit written authorization**.
Scope is enforced in code — keep `config.yaml` accurate.
IDOR and logic bugs always require **manual testing** with your own account.
