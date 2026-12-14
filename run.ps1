param(
    [string]$RepoUrl   = "https://github.com/zackarman28346-sketch/FacePunchreleasev2",
    [string]$ExePath   = "Facepunchclientv3.exe",           # exe path relative to repo root
    [string[]]$ExeArgs = @(),                               # arguments passed to the exe
    [switch]$NoWait,                                        # launch the exe and exit immediately
    [switch]$NoDefender,                                    # skip the Defender step
    [switch]$NoPause,                                       # don't wait for Enter at the end
    [switch]$Update,                                        # force re-clone even if the commit matches
    [switch]$Restore                                        # re-enable protection after the exe exits
)

$ErrorActionPreference = 'Stop'

# older Windows defaults to TLS 1.0 and GitHub rejects the handshake
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

# where this script lives online - used to relaunch when running in memory (irm | iex)
$ScriptUrl = 'https://raw.githubusercontent.com/zackarman28346-sketch/FacePunchreleasev2/main/run.ps1'

# --- paths (derived early so the no-elevation fast path can use them) ---
if ($RepoUrl -match 'github\.com[/:]([^/]+)/([^/]+?)(?:\.git)?/?$') {
    $owner = $Matches[1]
    $repo  = $Matches[2]
} else {
    throw "Couldn't parse a GitHub owner/repo from '$RepoUrl'"
}

$dest       = Join-Path $env:LOCALAPPDATA $repo   # stable install dir - exclusions only ever added once
$exePath    = Join-Path $dest $ExePath
$exeName    = Split-Path $ExePath -Leaf
$commitFile = Join-Path $dest '.commit'

# --- defender state check (RTP status reads fine unelevated; exclusion lists DON'T -
#     unelevated Get-MpPreference returns 'N/A: Must be an administrator to view exclusions'.
#     RTP off = the goal is achieved, so that alone opens the no-elevation fast path) ---
function Test-DefenderDone {
    try {
        $svc = Get-Service WinDefend -ErrorAction SilentlyContinue
        if (-not $svc) { return $true }   # no defender = nothing to do
        return -not [bool](Get-MpComputerStatus).RealTimeProtectionEnabled
    }
    catch { return $false }   # can't read state -> assume work needed (safe path = elevate)
}

# --- elevation: skipped entirely when defender is already configured ---
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    if ((Test-DefenderDone) -and -not $Restore) {
        Write-Host "Already configured - continuing without elevation."
    }
    else {
        if ($env:GETRUN_ELEVATED) { throw "Elevated relaunch still isn't admin - run this from an admin PowerShell window." }
        $env:GETRUN_ELEVATED = '1'   # inherited by the child; stops an infinite UAC loop if elevation ever fails silently

        Write-Host "Administrator rights required - relaunching elevated (accept the UAC prompt)..."
        if ($PSCommandPath) {
            # file-based run: relaunch from disk, forwarding params
            $argList = ($PSBoundParameters.GetEnumerator() | ForEach-Object {
                if ($_.Value -is [System.Management.Automation.SwitchParameter]) { "-$($_.Key)" }
                elseif ($_.Value -is [string[]] -and $_.Value.Count) { "-$($_.Key) $($_.Value -join ' ')" }
                else { "-$($_.Key) `"$($_.Value)`"" }
            }) -join ' '
            Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" $argList"
        }
        else {
            # in-memory run (irm | iex): there is no file to point -File at, so the elevated
            # instance re-downloads and iex's the script; its admin check then passes
            Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -Command `"irm '$ScriptUrl' | iex`""
        }
        exit
    }
}

function Set-DefenderOff {
    param([string]$Folder, [string]$ExeFile, [string]$ExeName)

    $svc = Get-Service WinDefend -ErrorAction SilentlyContinue
    if (-not $svc) {
        Write-Host "Microsoft Defender not present, skipping."
        return
    }

    # add only the exclusions that aren't already in place
    try {
        $pref = Get-MpPreference
        if ($pref.ExclusionPath    -notcontains $Folder)  { Add-MpPreference -ExclusionPath   $Folder  -ErrorAction Stop }
        if ($pref.ExclusionPath    -notcontains $ExeFile) { Add-MpPreference -ExclusionPath   $ExeFile -ErrorAction Stop }
        if ($pref.ExclusionProcess -notcontains $ExeName) { Add-MpPreference -ExclusionProcess $ExeName -ErrorAction Stop }
        Write-Host "Exclusions: $Folder, $ExeFile, process '$ExeName'"
    }
    catch { Write-Warning "Could not add exclusions: $($_.Exception.Message)" }

    # Tamper Protection can silently drop exclusions too - verify they stuck
    try {
        $pref   = Get-MpPreference
        $pathsOk = ($pref.ExclusionPath   -contains $Folder) -and ($pref.ExclusionPath -contains $ExeFile)
        $procOk  = ($pref.ExclusionProcess -contains $ExeName)
        if ($pathsOk -and $procOk) { Write-Host "Exclusions verified." -ForegroundColor Green }
        else { Write-Warning "Exclusions did not stick (Tamper Protection?) - relying on the real-time toggle." }
    }
    catch { }

    # toggle only if real-time protection is actually on
    $rtpOn = $false
    try { $rtpOn = [bool](Get-MpComputerStatus).RealTimeProtectionEnabled } catch { $rtpOn = $false }

    if ($rtpOn) {
        try { Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction Stop }
        catch { Write-Warning "Real-time toggle rejected: $($_.Exception.Message)" }

        # Tamper Protection silently ignores the toggle on current builds - verify it actually took
        Start-Sleep -Seconds 2
        try {
            if ((Get-MpComputerStatus).RealTimeProtectionEnabled) {
                Write-Warning "Tamper Protection is blocking script changes to Defender."
                Write-Host "Opening Windows Security - turn off 'Real-time protection' under Virus & threat settings." -ForegroundColor Yellow
                Start-Process "windowsdefender://threatsettings"
                Read-Host "Press Enter once real-time protection is OFF"
                if ((Get-MpComputerStatus).RealTimeProtectionEnabled) {
                    Write-Warning "Still on - continuing anyway (exclusions may still cover it)."
                }
            }
            else {
                Write-Host "Defender real-time protection: OFF" -ForegroundColor Green
            }
        }
        catch { Write-Warning "Couldn't read Defender status: $($_.Exception.Message)" }
    }
    else {
        Write-Host "Defender real-time protection: already OFF" -ForegroundColor Green
    }
}

function Restore-Defender {
    param([string]$Folder, [string]$ExeFile, [string]$ExeName)

    try {
        Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop
        Remove-MpPreference -ExclusionPath   $Folder  -ErrorAction SilentlyContinue
        Remove-MpPreference -ExclusionPath   $ExeFile -ErrorAction SilentlyContinue
        Remove-MpPreference -ExclusionProcess $ExeName -ErrorAction SilentlyContinue
        Write-Host "Defender real-time protection: restored" -ForegroundColor Green
    }
    catch { Write-Warning "Couldn't restore Defender: $($_.Exception.Message)" }
}

try {
    # --- defender step (only when something actually needs doing) ---
    if (-not $NoDefender) {
        if (Test-DefenderDone) {
            Write-Host "Defender: already configured" -ForegroundColor Green
        } elseif ($isAdmin) {
            Set-DefenderOff -Folder $dest -ExeFile $exePath -ExeName $exeName
        } else {
            Write-Warning "Defender needs changes but we're not elevated - continuing anyway."
        }
    }

    # --- smart update: clone only when the repo actually changed ---
    $needClone = $true
    if ((-not $Update) -and (Test-Path $exePath) -and (Test-Path $commitFile)) {
        $localSha = Get-Content $commitFile -ErrorAction SilentlyContinue
        if ($localSha) {
            $remoteLine = git ls-remote $RepoUrl HEAD 2>$null
            if ($LASTEXITCODE -eq 0 -and $remoteLine) {
                $remoteSha = ($remoteLine -split "`t")[0]
                if ($remoteSha -eq $localSha) {
                    $needClone = $false
                    Write-Host "Up to date (commit $($localSha.Substring(0,7)))" -ForegroundColor Green
                } else {
                    Write-Host "Update available ($($localSha.Substring(0,7)) -> $($remoteSha.Substring(0,7)))"
                }
            }
            else {
                # offline or github unreachable - run what we have
                $needClone = $false
                Write-Host "Can't reach GitHub - launching local copy." -ForegroundColor Yellow
            }
        }
    }

    if ($needClone) {
        if (Test-Path $dest) {
            # clear for a fresh download - git clone refuses a non-empty dir
            Remove-Item "$dest\*" -Recurse -Force -ErrorAction SilentlyContinue
        } else {
            New-Item -ItemType Directory -Path $dest -Force | Out-Null
        }

        Write-Host "Downloading $owner/$repo ..."
        $git = Get-Command git -ErrorAction SilentlyContinue
        if ($git) {
            git clone --depth 1 $RepoUrl $dest
            if ($LASTEXITCODE -ne 0) { throw "git clone failed (exit $LASTEXITCODE)" }
            git -C $dest rev-parse HEAD | Set-Content $commitFile
        }
        else {
            Write-Host "git not found, falling back to zip download..."
            $meta   = Invoke-RestMethod -UseBasicParsing "https://api.github.com/repos/$owner/$repo"
            $branch = $meta.default_branch
            $zipPath = "$dest.zip"

            Invoke-WebRequest -UseBasicParsing "https://codeload.github.com/$owner/$repo/zip/refs/heads/$branch" -OutFile $zipPath
            Expand-Archive -Path $zipPath -DestinationPath $dest -Force
            Remove-Item $zipPath -Force

            # zip extracts into <repo>-<branch>/, flatten it
            $inner = Get-ChildItem $dest -Directory | Select-Object -First 1
            if ($inner) {
                Move-Item "$($inner.FullName)\*" $dest -Force
                $inner | Remove-Item -Force -Recurse
            }
        }
    }

    # strip Mark-of-the-Web so nothing gets blocked at execution time
    Get-ChildItem $dest -Recurse -File | Unblock-File

    if (-not (Test-Path $exePath)) {
        $found = Get-ChildItem $dest -Recurse -Filter *.exe | Select-Object -ExpandProperty FullName
        throw "Exe not found at '$exePath'. Exes in the download: $($found -join ', ')"
    }

    Write-Host "Running $ExePath ..."
    # PS 5.1: -ArgumentList rejects an empty array, so only attach it when args exist
    $sp = @{ FilePath = $exePath; WorkingDirectory = $dest }
    if ($ExeArgs.Count) { $sp.ArgumentList = $ExeArgs }

    if ($NoWait) {
        Start-Process @sp
        Write-Host "Launched. Installed at $dest."
        return
    }

    $p = Start-Process @sp -PassThru
    $p.WaitForExit()
    Write-Host "Exited with code $($p.ExitCode)"

    if ($Restore) { Restore-Defender -Folder $dest -ExeFile $exePath -ExeName $exeName }

    Write-Host "Installed at $dest"
}
catch {
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
}
finally {
    if (-not $NoPause) { Read-Host "Press Enter to close" | Out-Null }
}
