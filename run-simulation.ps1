<#
.SYNOPSIS
  Hannibal Protocol - one-command local test simulation and Lab Console (Windows).

.DESCRIPTION
  Runs the engineering simulation on this PC and opens the Lab Console:
    1. checks for the .NET 10 SDK and Python 3.11 or newer
    2. creates .venv and installs the Python requirements
    3. runs one evaluation run (python -m evaluation run):
         preflight -> build -> test suites -> scenario corpus -> seal -> compute -> lifecycle -> import
       On Windows the build step compiles the FULL solution (ETW collectors, services,
       WPF dashboard) and records windows_build.json - the project's native build evidence.
    4. starts the Lab Console on http://127.0.0.1:<Port>/ (loopback only)

  Needs no administrator rights. Installs no service, changes no system setting,
  deploys no decoy, and has no effector: every containment action is simulated.
  The scenario results are engineering simulation evidence, not native Windows
  validation and not a measure of protection.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\run-simulation.ps1
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\run-simulation.ps1 -WithAttack -Replays 3
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\run-simulation.ps1 -ConsoleOnly
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\run-simulation.ps1 -NoSuites -NoConsole   # CI: run and exit
#>
[CmdletBinding()]
param(
    [switch]$NoSuites,        # skip pytest, Core tests, smoke tests and the drill
    [switch]$NoWindowsBuild,  # build only the simulator, not the full solution
    [switch]$WithAttack,      # download MITRE ATT&CK and build the local knowledge graph (about 55 MB)
    [ValidateRange(1, 5)][int]$Replays = 2,
    [ValidateRange(1024, 65535)][int]$Port = 8765,
    [switch]$NoBrowser,
    [switch]$ConsoleOnly,     # skip the run; just open the console on existing runs
    [switch]$NoConsole        # run, then exit without starting the console (CI)
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Root = $PSScriptRoot
Set-Location -LiteralPath $Root
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'
$env:PYTHONDONTWRITEBYTECODE = '1'

$AttackUrl = 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json'
$CacheDir = Join-Path $Root '.cache'
$AttackJson = Join-Path $CacheDir 'enterprise-attack.json'
$AttackDb = Join-Path $CacheDir 'attack-kg.db'
$OnWindows = ($env:OS -eq 'Windows_NT')   # $IsWindows does not exist in Windows PowerShell 5.1
if ($OnWindows) { $VenvPy = Join-Path $Root '.venv\Scripts\python.exe' } else { $VenvPy = Join-Path $Root '.venv/bin/python' }

function Say([string]$Text) { Write-Host "==> $Text" -ForegroundColor Green }
function Note([string]$Text) { Write-Host "    $Text" -ForegroundColor DarkGray }
function Fail([string]$Text) { Write-Host "ERROR: $Text" -ForegroundColor Red; exit 1 }

function Invoke-Checked([string]$File, [string[]]$Arguments, [string]$What) {
    & $File @Arguments
    if ($LASTEXITCODE -ne 0) { Fail "$What failed (exit $LASTEXITCODE)." }
}

Write-Host ''
Write-Host 'Hannibal Protocol - local test simulation' -ForegroundColor White
Write-Host 'Engineering simulation only: no effector, no installed service, no protection claim.' -ForegroundColor DarkYellow
Write-Host ''

# ---------------------------------------------------------------- 1. toolchain
Say 'Checking the .NET 10 SDK'
$dotnet = Get-Command dotnet -ErrorAction SilentlyContinue
if (-not $dotnet) {
    Fail ".NET SDK not found. Install it with:  winget install Microsoft.DotNet.SDK.10   (then open a new PowerShell window)"
}
$sdks = @(& dotnet --list-sdks)
$sdk10 = @($sdks | Where-Object { $_ -match '^10\.' })
if ($sdk10.Count -eq 0) {
    Fail ".NET 10 SDK not found (installed: $($sdks -join '; ')). Install it with:  winget install Microsoft.DotNet.SDK.10"
}
Note ("found " + ($sdk10[-1] -split ' ')[0])

Say 'Checking Python 3.11 or newer'
$python = $null
$candidates = @(@('py', '-3.13'), @('py', '-3.12'), @('py', '-3.11'), @('py', '-3'), @('python'), @('python3'))
foreach ($c in $candidates) {
    $exe = Get-Command $c[0] -ErrorAction SilentlyContinue
    if (-not $exe) { continue }
    $pre = @()
    if ($c.Count -gt 1) { $pre = $c[1..($c.Count - 1)] }
    try {
        # No quote characters in this probe: Windows PowerShell 5.1 does not escape embedded
        # double quotes when it passes arguments to a native program.
        $v = & $exe.Source @pre -c 'import sys; print(sys.version_info[0] * 100 + sys.version_info[1])' 2>$null
    } catch { continue }
    if ($LASTEXITCODE -ne 0 -or -not $v) { continue }   # e.g. the Microsoft Store stub
    $num = 0
    if (-not [int]::TryParse("$v".Trim(), [ref]$num)) { continue }
    $ver = '{0}.{1}' -f [math]::Floor($num / 100), ($num % 100)
    if ($num -ge 311 -and $num -lt 400) { $python = @($exe.Source) + $pre; Note "found Python $ver ($($exe.Source) $($pre -join ' '))"; break }
}
if (-not $python) {
    Fail "Python 3.11+ not found. Install it with:  winget install Python.Python.3.12   (then open a new PowerShell window)"
}

# ---------------------------------------------------------------- 2. venv
if (-not (Test-Path -LiteralPath $VenvPy)) {
    Say 'Creating .venv'
    $pyExe = $python[0]
    $pyArgs = @()
    if ($python.Count -gt 1) { $pyArgs = $python[1..($python.Count - 1)] }
    Invoke-Checked $pyExe ($pyArgs + @('-m', 'venv', '.venv')) 'Creating the virtual environment'
}
Say 'Installing Python requirements into .venv'
Invoke-Checked $VenvPy @('-m', 'pip', 'install', '--disable-pip-version-check', '--quiet',
    '-r', 'ml/requirements.txt', '-r', 'evaluation/requirements.txt', 'pytest', 'cryptography', 'cbor2>=5.6,<7') 'pip install'

# ---------------------------------------------------------------- 3. ATT&CK (optional)
if ($WithAttack -and -not (Test-Path -LiteralPath $AttackDb)) {
    New-Item -ItemType Directory -Force -Path $CacheDir | Out-Null
    if (-not (Test-Path -LiteralPath $AttackJson)) {
        Say 'Downloading MITRE ATT&CK (Enterprise, STIX 2.1)'
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $ProgressPreference = 'SilentlyContinue'   # Invoke-WebRequest is very slow with the progress bar on PS 5.1
        Invoke-WebRequest -Uri $AttackUrl -OutFile $AttackJson -UseBasicParsing
    }
    Say 'Building the local ATT&CK knowledge graph'
    Invoke-Checked $VenvPy @('-m', 'kg.build_attack_kg', '--attack-stix', $AttackJson, '--out', $AttackDb) 'Building the knowledge graph'
    Note 'MITRE ATT&CK is used under the MITRE ATT&CK Terms of Use. .cache\ is not committed.'
}

# ---------------------------------------------------------------- 4. evaluation run
$runFailed = $false
if (-not $ConsoleOnly) {
    $runArgs = @('-m', 'evaluation', 'run', '--replays', "$Replays")
    if ($NoSuites) { $runArgs += '--no-suites' }
    if ($NoWindowsBuild) { $runArgs += @('--windows-build', 'no') }
    if (Test-Path -LiteralPath $AttackDb) { $runArgs += @('--attack-db', $AttackDb) }
    Say "Running: python $($runArgs -join ' ')"
    Note 'First run restores NuGet packages and builds the solution: allow several minutes.'
    & $VenvPy @runArgs
    if ($LASTEXITCODE -ne 0) {
        $runFailed = $true
        Write-Host "The evaluation run did not complete (exit $LASTEXITCODE). The console shows which step failed and its log." -ForegroundColor Yellow
    }
}

# ---------------------------------------------------------------- 5. console
if ($NoConsole) {
    if ($runFailed) { exit 1 }
    Say 'Done. Start the console later with: .\run-simulation.ps1 -ConsoleOnly'
    exit 0
}
Say "Starting the Lab Console on http://127.0.0.1:$Port/  (Ctrl+C to stop)"
Note 'Runs are kept in .\runs (not committed). Send back runs\<run-id>\derived\report.md and windows_build.json.'
$consoleArgs = @('-m', 'console.server', '--port', "$Port")
if ($NoBrowser) { $consoleArgs += '--no-browser' }
& $VenvPy @consoleArgs
if ($runFailed) { exit 1 }
exit $LASTEXITCODE
