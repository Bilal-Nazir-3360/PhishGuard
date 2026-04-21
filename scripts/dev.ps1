<#
.SYNOPSIS
  Start ML API, backend, and frontend together in three new PowerShell windows.
.NOTES
  Requires: Python 3.10+, Node 18+, npm. Run once:
    cd ml-api;   python -m venv .venv; .venv\Scripts\Activate.ps1; pip install -r requirements.txt
    cd backend;  npm install
    cd frontend; npm install
#>

$root = Split-Path -Parent $PSScriptRoot

Start-Process powershell -ArgumentList @(
  "-NoExit", "-Command",
  "cd `"$root\ml-api`"; if (Test-Path .venv\Scripts\Activate.ps1) { . .venv\Scripts\Activate.ps1 }; python run.py"
)

Start-Sleep -Seconds 2

Start-Process powershell -ArgumentList @(
  "-NoExit", "-Command",
  "cd `"$root\backend`"; npm start"
)

Start-Sleep -Seconds 1

Start-Process powershell -ArgumentList @(
  "-NoExit", "-Command",
  "cd `"$root\frontend`"; npm run dev"
)

Write-Host "Launched ML API (http://localhost:8000), backend (http://localhost:5000), frontend (http://localhost:5173)."
