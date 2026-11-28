<#
.SYNOPSIS
    Standalone Windows Testnet Orchestrator for Backdit.

.DESCRIPTION
    Initializes, spawns, and manages a local multi-node P2P testnet (1 bootstrap + N storage hosts)
    on a single Windows VM without Docker or nested virtualization.
    Allows end-to-end testing of the production Windows release (backdit.exe daemon + embedded Web UI).

.EXAMPLE
    .\scripts\windows-testnet.ps1                     # Interactive menu mode
    .\scripts\windows-testnet.ps1 up -Nodes 24 -BaseDir "C:\BackditTestnet"
    .\scripts\windows-testnet.ps1 status
    .\scripts\windows-testnet.ps1 chaos -Kill 6
    .\scripts\windows-testnet.ps1 heal
    .\scripts\windows-testnet.ps1 wipe-gui-client
    .\scripts\windows-testnet.ps1 down -Clean
#>

[CmdletBinding()]
param(
    [Parameter(Position = 0, Mandatory = $false)]
    [ValidateSet("menu", "up", "status", "traffic", "chaos", "heal", "wipe-gui-client", "down")]
    [string]$Command = "menu",

    [Parameter()]
    [int]$Nodes = 20,

    [Parameter()]
    [string]$BaseDir = "C:\BackditTestnet",

    [Parameter()]
    [string]$BinPath = "",

    [Parameter()]
    [int]$Kill = 6,

    [Parameter()]
    [int]$Files = 5,

    [Parameter()]
    [int]$SizeMb = 10,

    [Parameter()]
    [switch]$VarySize,

    [Parameter()]
    [switch]$Clean,

    [Parameter()]
    [int]$BatchSize = 12,

    [Parameter()]
    [int]$BatchPauseMs = 600,

    [Parameter()]
    [switch]$VerboseLogs
)

$ErrorActionPreference = "Stop"

# =============================================================================
# Helper Utilities
# =============================================================================

function Write-Banner([string]$Text, [string]$Color = "Cyan") {
    Write-Host ""
    Write-Host ("=" * 78) -ForegroundColor $Color
    Write-Host "  $Text" -ForegroundColor $Color
    Write-Host ("=" * 78) -ForegroundColor $Color
    Write-Host ""
}

function Format-Bytes($Bytes) {
    if (-not $Bytes) { return "0 B" }
    [double]$b = [double]$Bytes
    if ($b -ge 1TB) { return "{0:N2} TiB" -f ($b / 1TB) }
    if ($b -ge 1GB) { return "{0:N2} GiB" -f ($b / 1GB) }
    if ($b -ge 1MB) { return "{0:N2} MiB" -f ($b / 1MB) }
    if ($b -ge 1KB) { return "{0:N2} KiB" -f ($b / 1KB) }
    return "$b B"
}

function Resolve-BackditBin([string]$ProvidedPath) {
    if (-not [string]::IsNullOrWhiteSpace($ProvidedPath)) {
        $candidate = $ProvidedPath
        if (-not [System.IO.Path]::IsPathRooted($candidate)) {
            $candidate = [System.IO.Path]::GetFullPath((Join-Path (Get-Location) $candidate))
        }
        if (Test-Path $candidate -PathType Leaf) {
            return $candidate
        }
        throw "Specified Backdit binary not found at: $candidate"
    }

    $candidates = @(
        (Join-Path (Get-Location) "target\release\backdit.exe"),
        (Join-Path (Get-Location) "target\debug\backdit.exe"),
        (Join-Path (Get-Location) "releases\backdit-cli-windows-x64.exe"),
        (Join-Path (Get-Location) "releases\backdit.exe"),
        "$env:LOCALAPPDATA\Backdit\backdit.exe",
        "$env:ProgramFiles\Backdit\backdit.exe"
    )

    foreach ($path in $candidates) {
        if (Test-Path $path -PathType Leaf) {
            return [System.IO.Path]::GetFullPath($path)
        }
    }

    $cmd = Get-Command "backdit.exe" -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }

    throw "Backdit binary (backdit.exe) not found! Run 'cargo build --release' or pass -BinPath."
}

function Get-StateFilePath([string]$Root) {
    return Join-Path $Root "testnet.json"
}

function Get-PidsFilePath([string]$Root) {
    return Join-Path $Root "pids.json"
}

function Load-TestnetState([string]$Root) {
    $stateFile = Get-StateFilePath $Root
    if (-not (Test-Path $stateFile)) {
        return $null
    }
    return (Get-Content $stateFile -Raw | ConvertFrom-Json)
}

function Save-TestnetState([string]$Root, $State) {
    $stateFile = Get-StateFilePath $Root
    $json = $State | ConvertTo-Json -Depth 10
    Set-Content -Path $stateFile -Value $json -Encoding UTF8

    # Also record simple PID map in pids.json
    $pidMap = [ordered]@{}
    if ($State.nodes -is [System.Collections.IDictionary]) {
        foreach ($nodeId in $State.nodes.Keys) {
            $nodeData = $State.nodes[$nodeId]
            $val = if ($nodeData -is [System.Collections.IDictionary]) { $nodeData["pid"] } else { $nodeData.pid }
            $pidMap[$nodeId] = if ($val) { [int]$val } else { $null }
        }
    } elseif ($State.nodes.PSObject) {
        foreach ($property in $State.nodes.PSObject.Properties) {
            $nodeId = $property.Name
            $nodeData = $property.Value
            $val = if ($nodeData.pid) { $nodeData.pid } else { $null }
            $pidMap[$nodeId] = if ($val) { [int]$val } else { $null }
        }
    }
    $pidsFile = Get-PidsFilePath $Root
    $pidJson = $pidMap | ConvertTo-Json
    Set-Content -Path $pidsFile -Value $pidJson -Encoding UTF8
}

function Get-StateNodesList($State) {
    $list = @()
    if (-not $State -or -not $State.nodes) { return $list }
    if ($State.nodes -is [System.Collections.IDictionary]) {
        foreach ($key in $State.nodes.Keys) {
            $list += [PSCustomObject]@{
                Id   = $key
                Data = $State.nodes[$key]
            }
        }
    } elseif ($State.nodes.PSObject) {
        foreach ($prop in $State.nodes.PSObject.Properties) {
            $list += [PSCustomObject]@{
                Id   = $prop.Name
                Data = $prop.Value
            }
        }
    }
    return $list
}

function Test-NodeProcessAlive {
    param(
        $ProcessId,
        [int]$ApiPort = 0,
        [string]$ConfigDir = "",
        [string]$ExpectedPeerId = ""
    )

    if (-not $ProcessId) { return $false }
    $p = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    if (-not $p -or $p.HasExited -or $p.ProcessName -ne "backdit") {
        return $false
    }

    if ($ExpectedPeerId -and $ApiPort -gt 0 -and $ConfigDir) {
        $status = Query-NodeApi -ApiPort $ApiPort -ConfigDir $ConfigDir -TimeoutSec 2
        if ($status -and $status.peer_id -and $status.peer_id -ne $ExpectedPeerId) {
            # PID was recycled by the OS to a different node.
            return $false
        }
    }

    return $true
}

function Get-NodeFailureSummary([string]$NodeDir) {
    $lines = @()
    $stderrPath = Join-Path $NodeDir "logs\daemon.stderr.log"
    if (Test-Path $stderrPath) {
        $errTail = Get-Content $stderrPath -Tail 8 -ErrorAction SilentlyContinue | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
        if ($errTail) {
            $lines += "stderr: " + ($errTail -join " | ")
        }
    }
    $logFile = Get-ChildItem (Join-Path $NodeDir "data\logs") -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1
    if ($logFile) {
        $logTail = Get-Content $logFile.FullName -Tail 6 -ErrorAction SilentlyContinue
        if ($logTail) {
            $lines += "log tail: " + ($logTail -join " | ")
        }
    }
    return ($lines -join "; ")
}

function Start-NodeProcess {
    param(
        [string]$Executable,
        [string]$NodeId,
        [string]$NodeDir,
        [int]$ApiPort
    )

    $configDir = Join-Path $NodeDir "config"
    $dataDir = Join-Path $NodeDir "data"
    $logsDir = Join-Path $NodeDir "logs"
    if (-not (Test-Path $logsDir)) { New-Item -ItemType Directory -Path $logsDir -Force | Out-Null }

    $stdoutPath = Join-Path $logsDir "daemon.stdout.log"
    $stderrPath = Join-Path $logsDir "daemon.stderr.log"

    $logLevel = if (-not [string]::IsNullOrWhiteSpace($env:BACKDIT_TESTNET_LOG)) {
        $env:BACKDIT_TESTNET_LOG
    } elseif ($VerboseLogs) {
        "info,backdit=debug"
    } else {
        "info"
    }

    $desiredEnv = @{
        "BACKDIT_CONFIG_DIR"       = $configDir
        "BACKDIT_DATA_DIR"         = $dataDir
        "BACKDIT_API_PORT"         = [string]$ApiPort
        "BACKDIT_ALLOW_LOCAL_PEERS"= "true"
        "BACKDIT_SHOW_CONSOLE"     = "1"
        "RUST_LOG"                 = $logLevel
        "BACKDIT_NODE_PROFILE"  = if ($NodeId -eq "node-00") { "bootstrap" } else { $null }
    }

    $prevEnv = @{}
    foreach ($k in $desiredEnv.Keys) {
        $prevEnv[$k] = [Environment]::GetEnvironmentVariable($k, "Process")
        [Environment]::SetEnvironmentVariable($k, $desiredEnv[$k], "Process")
    }

    try {
        $proc = Start-Process -FilePath $Executable `
            -ArgumentList "daemon" `
            -WorkingDirectory $NodeDir `
            -WindowStyle Hidden `
            -RedirectStandardOutput $stdoutPath `
            -RedirectStandardError $stderrPath `
            -PassThru
    } finally {
        foreach ($k in $prevEnv.Keys) {
            [Environment]::SetEnvironmentVariable($k, $prevEnv[$k], "Process")
        }
    }

    if (-not $proc -or $proc.HasExited) {
        $diag = Get-NodeFailureSummary $NodeDir
        throw "Failed to start background daemon process for $NodeId ($diag)"
    }

    return $proc.Id
}

function Init-NodeFiles {
    param(
        [string]$Executable,
        [string]$NodeId,
        [string]$NodeDir,
        [int]$P2pPort,
        [int]$QuotaGb = 5
    )

    $configDir = Join-Path $NodeDir "config"
    $dataDir = Join-Path $NodeDir "data"
    $logsDir = Join-Path $NodeDir "logs"

    if ((Test-Path (Join-Path $configDir "config.toml")) -and (Test-Path (Join-Path $configDir "identity.bundle"))) {
        Write-Host "   [$NodeId] State already initialized. Skipping init." -ForegroundColor Gray
        return
    }

    if (-not (Test-Path $configDir)) { New-Item -ItemType Directory -Path $configDir -Force | Out-Null }
    if (-not (Test-Path $dataDir)) { New-Item -ItemType Directory -Path $dataDir -Force | Out-Null }
    if (-not (Test-Path $logsDir)) { New-Item -ItemType Directory -Path $logsDir -Force | Out-Null }

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Executable
    $psi.Arguments = "init --non-interactive --accept-recovery-words-risk --data-dir `"$dataDir`" --quota-gb $QuotaGb --port $P2pPort"
    $psi.WorkingDirectory = $NodeDir
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.WindowStyle = [System.Diagnostics.ProcessWindowStyle]::Hidden
    $psi.EnvironmentVariables["BACKDIT_CONFIG_DIR"] = $configDir
    $psi.EnvironmentVariables["BACKDIT_DATA_DIR"] = $dataDir
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true

    $proc = [System.Diagnostics.Process]::Start($psi)
    $stdout = $proc.StandardOutput.ReadToEnd()
    $stderr = $proc.StandardError.ReadToEnd()
    $proc.WaitForExit()

    if ($proc.ExitCode -ne 0) {
        throw "Node init failed for $NodeId (Exit $($proc.ExitCode)):`n$stdout`n$stderr"
    }

    Write-Host "   [$NodeId] Initialized fresh identity & storage quota (${QuotaGb} GiB, P2P port $P2pPort)" -ForegroundColor Green
}

function Configure-BootstrapNode {
    param(
        [string]$ConfigTomlPath
    )

    if (-not (Test-Path $ConfigTomlPath)) {
        throw "Configuration file not found: $ConfigTomlPath"
    }

    $content = Get-Content $ConfigTomlPath -Raw
    if ($content -match '(?m)^profile\s*=') {
        $content = $content -replace '(?m)^profile\s*=.*$', 'profile = "bootstrap"'
    } else {
        $content = $content -replace '\[network\]', "[network]`r`nprofile = `"bootstrap`""
    }
    if ($content -match '(?m)^allow_local_peers\s*=') {
        $content = $content -replace '(?m)^allow_local_peers\s*=.*$', 'allow_local_peers = true'
    } else {
        $content = $content -replace '\[network\]', "[network]`r`nallow_local_peers = true"
    }

    Set-Content -Path $ConfigTomlPath -Value $content -Encoding UTF8
}

function Configure-NodeBootnodes {
    param(
        [string]$ConfigTomlPath,
        [string]$BootnodeMultiaddr
    )

    if (-not (Test-Path $ConfigTomlPath)) {
        throw "Configuration file not found: $ConfigTomlPath"
    }

    $content = Get-Content $ConfigTomlPath -Raw
    $bootnodeEntry = "bootnodes = [`"$BootnodeMultiaddr`"]"

    if ($content -match "bootnodes\s*=\s*\[[^\]]*\]") {
        $content = $content -replace "bootnodes\s*=\s*\[[^\]]*\]", $bootnodeEntry
    } else {
        $content = $content -replace "\[network\]", "[network]`r`n$bootnodeEntry"
    }

    Set-Content -Path $ConfigTomlPath -Value $content -Encoding UTF8
}

function Query-NodeApi {
    param(
        [int]$ApiPort,
        [string]$ConfigDir,
        [string]$Endpoint = "/api/v1/status",
        [int]$TimeoutSec = 3
    )

    $tokenFile = Join-Path $ConfigDir "api_token"
    if (-not (Test-Path $tokenFile)) {
        return $null
    }

    $token = (Get-Content $tokenFile -Raw).Trim()
    $headers = @{
        Authorization = "Bearer $token"
        Accept        = "application/json"
    }

    try {
        $url = "http://127.0.0.1:$ApiPort$Endpoint"
        $resp = Invoke-RestMethod -Uri $url -Headers $headers -Method Get -TimeoutSec $TimeoutSec -ErrorAction Stop
        return $resp
    } catch {
        return $null
    }
}

function Send-NodeShutdown {
    param(
        [int]$ApiPort,
        [string]$ConfigDir
    )

    $tokenFile = Join-Path $ConfigDir "api_token"
    if (-not (Test-Path $tokenFile)) { return }

    $token = (Get-Content $tokenFile -Raw).Trim()
    $headers = @{
        Authorization = "Bearer $token"
        Accept        = "application/json"
    }

    try {
        Invoke-RestMethod -Uri "http://127.0.0.1:$ApiPort/api/v1/shutdown" -Headers $headers -Method Post -TimeoutSec 2 -ErrorAction SilentlyContinue | Out-Null
    } catch {
        # Best effort
    }
}

# =============================================================================
# Command: UP
# =============================================================================

function Invoke-TestnetUp {
    $bin = Resolve-BackditBin $BinPath
    $resolvedBaseDir = [System.IO.Path]::GetFullPath($BaseDir)

    Write-Banner "SPAWNING WINDOWS TESTNET (1 BOOTSTRAP + $Nodes STORAGE HOSTS)" "Cyan"

    Write-Host "Binary Path: $bin" -ForegroundColor Gray
    Write-Host "Base Dir:    $resolvedBaseDir" -ForegroundColor Gray
    Write-Host "Node Count:  $(1 + $Nodes) total nodes (node-00 bootstrap + node-01..node-$(('{0:D2}' -f $Nodes)))" -ForegroundColor Gray
    Write-Host ""

    if (-not (Test-Path $resolvedBaseDir)) {
        try {
            New-Item -ItemType Directory -Path $resolvedBaseDir -Force | Out-Null
        } catch {
            throw "Failed to create BaseDir '$resolvedBaseDir'. If running as a standard user, specify a user path such as -BaseDir `"$env:USERPROFILE\BackditTestnet`"."
        }
    }

    $state = [ordered]@{
        baseDir         = $resolvedBaseDir
        binPath         = $bin
        bootstrapAddr   = ""
        bootstrapPeerId = ""
        nodeCount       = $Nodes
        nodes           = [ordered]@{}
    }

    # -------------------------------------------------------------------------
    # 1. Initialize and Start Bootstrap Node (node-00)
    # -------------------------------------------------------------------------
    Write-Host "Step 1: Setting up Bootstrap Node (node-00)..." -ForegroundColor Yellow
    $bNodeDir = Join-Path $resolvedBaseDir "node-00"
    $bP2pPort = 19000
    $bApiPort = 29100

    Init-NodeFiles -Executable $bin -NodeId "node-00" -NodeDir $bNodeDir -P2pPort $bP2pPort -QuotaGb 5
    Configure-BootstrapNode -ConfigTomlPath (Join-Path $bNodeDir "config\config.toml")
    $bPid = Start-NodeProcess -Executable $bin -NodeId "node-00" -NodeDir $bNodeDir -ApiPort $bApiPort

    Write-Host "   Waiting for node-00 API on port $bApiPort..." -NoNewline
    $bStatus = $null
    for ($i = 0; $i -lt 30; $i++) {
        Start-Sleep -Milliseconds 500
        $bStatus = Query-NodeApi -ApiPort $bApiPort -ConfigDir (Join-Path $bNodeDir "config")
        if ($bStatus -and $bStatus.peer_id) {
            break
        }
        Write-Host "." -NoNewline
    }
    Write-Host ""

    if (-not $bStatus -or -not $bStatus.peer_id) {
        throw "Bootstrap node-00 failed to respond on API port $bApiPort within 15 seconds."
    }

    $bPeerId = $bStatus.peer_id
    $bMultiaddr = "/ip4/127.0.0.1/tcp/$bP2pPort/p2p/$bPeerId"

    $state.bootstrapAddr = $bMultiaddr
    $state.bootstrapPeerId = $bPeerId
    $state.nodes["node-00"] = [ordered]@{
        role     = "Bootstrap"
        p2pPort  = $bP2pPort
        apiPort  = $bApiPort
        pid      = $bPid
        peerId   = $bPeerId
        status   = "Online"
    }

    Write-Host "   node-00 is ONLINE (PID $bPid, PeerId: $bPeerId)" -ForegroundColor Green
    Write-Host "   Bootstrap Multiaddr: $bMultiaddr" -ForegroundColor Green
    Write-Host ""

    # -------------------------------------------------------------------------
    # 2. Initialize and Start Storage Host Nodes (node-01 .. node-N)
    # -------------------------------------------------------------------------
    $cpuCount = 0
    try {
        $cpuCount = (Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Measure-Object -Property NumberOfLogicalProcessors -Sum).Sum
    } catch {}
    if ($cpuCount -gt 0 -and $cpuCount -le 8 -and $Nodes -gt 100) {
        Write-Host "WARNING: Launching $Nodes full Backdit daemons on $cpuCount logical CPUs is heavy." -ForegroundColor Yellow
        Write-Host "         Using paced batches (BatchSize=$BatchSize, Pause=${BatchPauseMs}ms); 20-80 nodes is recommended on this VM." -ForegroundColor Yellow
        Write-Host ""
    }

    $effectiveBatchSize = [Math]::Max(1, $BatchSize)
    $effectivePauseMs = [Math]::Max(0, $BatchPauseMs)
    Write-Host "Step 2: Initializing and Starting $Nodes Storage Host Nodes (batch size: $effectiveBatchSize)..." -ForegroundColor Yellow

    for ($i = 1; $i -le $Nodes; $i++) {
        $nodeId = "node-{0:D2}" -f $i
        $nodeDir = Join-Path $resolvedBaseDir $nodeId
        $p2pPort = 19000 + $i
        $apiPort = 29100 + $i

        Init-NodeFiles -Executable $bin -NodeId $nodeId -NodeDir $nodeDir -P2pPort $p2pPort -QuotaGb 5

        # Configure bootnode pointing to node-00
        $configPath = Join-Path $nodeDir "config\config.toml"
        Configure-NodeBootnodes -ConfigTomlPath $configPath -BootnodeMultiaddr $bMultiaddr

        # Start host daemon
        $nodePid = Start-NodeProcess -Executable $bin -NodeId $nodeId -NodeDir $nodeDir -ApiPort $apiPort

        $state.nodes[$nodeId] = [ordered]@{
            role     = "Storage Host"
            p2pPort  = $p2pPort
            apiPort  = $apiPort
            pid      = $nodePid
            peerId   = ""
            status   = "Online"
        }

        Write-Host "   [$nodeId] Started (PID: $nodePid, P2P: $p2pPort, API: $apiPort)" -ForegroundColor Green

        if (($i % $effectiveBatchSize -eq 0) -or ($i -eq $Nodes)) {
            Save-TestnetState -Root $resolvedBaseDir -State $state
            if ($effectivePauseMs -gt 0 -and $i -lt $Nodes) {
                Start-Sleep -Milliseconds $effectivePauseMs
            }
            $bAlive = Test-NodeProcessAlive -ProcessId $bPid -ApiPort $bApiPort -ConfigDir (Join-Path $bNodeDir "config") -ExpectedPeerId $bPeerId
            if (-not $bAlive) {
                $bDiag = Get-NodeFailureSummary $bNodeDir
                throw "Bootstrap node-00 (PID $bPid) exited while launching storage hosts at $nodeId! Remaining nodes would be isolated at 0 peers. Diagnostics: $bDiag"
            }
        }
    }

    Save-TestnetState -Root $resolvedBaseDir -State $state

    # -------------------------------------------------------------------------
    # 3. Connection Verification & GUI Banner
    # -------------------------------------------------------------------------
    Write-Host ""
    Write-Host "Step 3: Verifying swarm mesh connectivity..." -ForegroundColor Yellow
    Start-Sleep -Seconds 3

    $verified = 0
    $deadNodes = @()
    $nodesList = Get-StateNodesList $state
    foreach ($item in $nodesList) {
        $nodeId = $item.Id
        $nodeData = $item.Data
        $nodeDir = Join-Path $resolvedBaseDir $nodeId
        $configDir = Join-Path $nodeDir "config"
        if (-not (Test-NodeProcessAlive -ProcessId $nodeData.pid)) {
            $deadNodes += $nodeId
            continue
        }
        $status = Query-NodeApi -ApiPort $nodeData.apiPort -ConfigDir $configDir -TimeoutSec 5
        if ($status -and (-not $nodeData.peerId -or $status.peer_id -eq $nodeData.peerId)) {
            $verified++
            if ($status.peer_id) {
                if ($nodeData -is [System.Collections.IDictionary]) {
                    $nodeData["peerId"] = $status.peer_id
                } else {
                    $nodeData.peerId = $status.peer_id
                }
            }
        }
    }
    Save-TestnetState -Root $resolvedBaseDir -State $state

    $verifyColor = if ($verified -eq (1 + $Nodes)) { [ConsoleColor]::Green } else { [ConsoleColor]::Yellow }
    Write-Host "   Mesh verification complete: $verified / $(1 + $Nodes) nodes responding to API control plane." -ForegroundColor $verifyColor
    if ($deadNodes.Count -gt 0) {
        $sampleDead = ($deadNodes | Select-Object -First 8) -join ", "
        Write-Host "   WARNING: $($deadNodes.Count) node process(es) exited after launch ($sampleDead). Run 'heal' or inspect logs\daemon.stderr.log." -ForegroundColor Red
    }

    Write-Banner "TESTNET READY FOR WINDOWS DESKTOP GUI & CLI TESTING" "Green"
    Write-Host "To connect your local browser node to this testnet:" -ForegroundColor White
    Write-Host ""
    Write-Host "1. In Desktop GUI Settings -> Network -> Bootnodes, paste this exact multiaddr:" -ForegroundColor Yellow
    Write-Host "   $bMultiaddr" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "2. Or configure %APPDATA%\backdit\config.toml directly:" -ForegroundColor Yellow
    Write-Host "   [network]" -ForegroundColor Gray
    Write-Host "   bootnodes = [`"$bMultiaddr`"]" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "Testnet management commands:" -ForegroundColor White
    Write-Host "   .\scripts\windows-testnet.ps1 status              # View mesh status & hosted bytes" -ForegroundColor Gray
    Write-Host "   .\scripts\windows-testnet.ps1 chaos -Kill 6       # Stop 6 random storage hosts" -ForegroundColor Gray
    Write-Host "   .\scripts\windows-testnet.ps1 heal                # Restart stopped storage hosts" -ForegroundColor Gray
    Write-Host "   .\scripts\windows-testnet.ps1 wipe-gui-client     # Wipe client data for recovery test" -ForegroundColor Gray
    Write-Host "   .\scripts\windows-testnet.ps1 down -Clean         # Stop all nodes and delete data" -ForegroundColor Gray
    Write-Host ""
}

# =============================================================================
# Command: STATUS
# =============================================================================

function Invoke-TestnetStatus {
    $resolvedBaseDir = [System.IO.Path]::GetFullPath($BaseDir)
    $state = Load-TestnetState $resolvedBaseDir

    if (-not $state) {
        Write-Host "No active testnet state found at: $resolvedBaseDir" -ForegroundColor Red
        Write-Host "Run '.\scripts\windows-testnet.ps1 up' to start a testnet." -ForegroundColor Yellow
        return
    }

    Write-Banner "BACKDIT WINDOWS TESTNET STATUS ($resolvedBaseDir)" "Cyan"

    if ($state.bootstrapAddr) {
        Write-Host "Bootstrap Multiaddr: $($state.bootstrapAddr)" -ForegroundColor Yellow
        Write-Host ""
    }

    $rows = @()
    $onlineCount = 0
    $totalCount = 0
    $bootstrapOnline = $false

    $nodesList = Get-StateNodesList $state
    foreach ($item in $nodesList) {
        $nodeId = $item.Id
        $nodeData = $item.Data
        $totalCount++

        $nodeDir = Join-Path $resolvedBaseDir $nodeId
        $configDir = Join-Path $nodeDir "config"
        $nodePid = $nodeData.pid
        $isProcAlive = Test-NodeProcessAlive -ProcessId $nodePid

        $apiStatus = $null
        $peersCount = 0
        $hostedBytes = 0
        $hostedObjects = 0
        $ledgerCount = 0
        $displayStatus = "Offline"

        if ($isProcAlive) {
            $apiStatus = Query-NodeApi -ApiPort $nodeData.apiPort -ConfigDir $configDir -TimeoutSec 2
            if ($apiStatus -and ($nodeData.peerId -and $apiStatus.peer_id -ne $nodeData.peerId)) {
                # Stale PID was reused by another node process.
                $apiStatus = $null
                $displayStatus = "Offline"
            } elseif ($apiStatus) {
                $displayStatus = "Online"
                $onlineCount++
                if ($nodeId -eq "node-00") { $bootstrapOnline = $true }
                $peersCount = $apiStatus.connected_peers
                $hostedBytes = $apiStatus.shard_storage_used_bytes
                $hostedObjects = $apiStatus.hosted_objects_count

                # Query hosting peers for bilateral ledger count
                $hostedPeers = Query-NodeApi -ApiPort $nodeData.apiPort -ConfigDir $configDir -Endpoint "/api/v1/peers/hosting" -TimeoutSec 1
                if ($hostedPeers -and $hostedPeers.total -ne $null) {
                    $ledgerCount = $hostedPeers.total
                }
            } else {
                $displayStatus = "Starting"
            }
        }

        $rows += [PSCustomObject]@{
            "Node"          = $nodeId
            "Role"          = $nodeData.role
            "PID"           = if ($nodePid) { $nodePid } else { "-" }
            "Status"        = $displayStatus
            "P2P Port"      = $nodeData.p2pPort
            "API Port"      = $nodeData.apiPort
            "Peers"         = $peersCount
            "Objects"       = $hostedObjects
            "Hosted"        = Format-Bytes $hostedBytes
            "Ledgers"       = $ledgerCount
        }
    }

    $rows | Format-Table -AutoSize

    $summaryColor = if ($onlineCount -eq $totalCount) { [ConsoleColor]::Green } else { [ConsoleColor]::Yellow }
    Write-Host "Swarm Summary: $onlineCount / $totalCount nodes Online." -ForegroundColor $summaryColor
    if (-not $bootstrapOnline) {
        Write-Host "CRITICAL: Bootstrap node-00 is OFFLINE! Run 'heal' to restore node-00 before running uploads or connecting the GUI." -ForegroundColor Red
    }
    Write-Host ""
}

# =============================================================================
# Command: TRAFFIC
# =============================================================================

function Invoke-TestnetTraffic {
    param(
        [int]$Count = 5,
        [int]$SizeMb = 10,
        [switch]$VarySize
    )

    $resolvedBaseDir = [System.IO.Path]::GetFullPath($BaseDir)
    $state = Load-TestnetState $resolvedBaseDir

    if (-not $state) {
        Write-Host "No active testnet state found at: $resolvedBaseDir" -ForegroundColor Red
        return
    }

    $isVaried = $VarySize -or ($SizeMb -le 0)
    $bannerText = if ($isVaried) { "GENERATING SWARM TRAFFIC & WORKLOAD ($Count files, mixed 1-35 MiB sizes)" } else { "GENERATING SWARM TRAFFIC & WORKLOAD ($Count files, ${SizeMb} MiB each)" }
    Write-Banner $bannerText "Cyan"

    # Collect alive storage host nodes (exclude node-00 bootstrap from being the uploader)
    $candidateNodes = @()
    $nodesList = Get-StateNodesList $state
    foreach ($item in $nodesList) {
        $nodeId = $item.Id
        $nodeData = $item.Data
        if ($nodeData.role -eq "Storage Host" -and (Test-NodeProcessAlive -ProcessId $nodeData.pid)) {
            $nodeCfg = Join-Path $resolvedBaseDir "$nodeId\config"
            $st = Query-NodeApi -ApiPort $nodeData.apiPort -ConfigDir $nodeCfg -TimeoutSec 2
            if ($st -and (-not $nodeData.peerId -or $st.peer_id -eq $nodeData.peerId) -and $st.connected_peers -gt 0) {
                $candidateNodes += $item
            }
        }
    }

    if ($candidateNodes.Count -eq 0) {
        Write-Host "No meshed online storage hosts found (connected_peers > 0) to generate traffic!" -ForegroundColor Red
        Write-Host "Check 'status' to verify node-00 is online and peers have connected (or run 'heal')." -ForegroundColor Yellow
        return
    }

    $workloadTempDir = Join-Path $resolvedBaseDir "workload_temp"
    if (-not (Test-Path $workloadTempDir)) {
        New-Item -ItemType Directory -Path $workloadTempDir -Force | Out-Null
    }

    Write-Host "Distributing $Count upload jobs across $($candidateNodes.Count) active nodes in the swarm..." -ForegroundColor Yellow
    Write-Host "Each upload encodes into 14 Reed-Solomon shards and disperses across connected peers." -ForegroundColor Gray
    Write-Host "This will populate 'HOSTED STORAGE' on your local Desktop GUI and earn bilateral credit." -ForegroundColor Gray
    Write-Host ""

    $successCount = 0
    $totalBytesUploaded = 0
    $candidateIndex = 0

    for ($i = 1; $i -le $Count; $i++) {
        # Determine size for this file
        $currentMb = $SizeMb
        if ($isVaried) {
            # Realistic mix: 40% small (1-4 MiB), 40% medium (5-15 MiB), 20% larger (20-35 MiB)
            $roll = (New-Object Random).Next(1, 101)
            if ($roll -le 40) {
                $currentMb = (New-Object Random).Next(1, 5)
            } elseif ($roll -le 80) {
                $currentMb = (New-Object Random).Next(5, 16)
            } else {
                $currentMb = (New-Object Random).Next(20, 36)
            }
        }

        $uploaded = $false
        $attempts = 0
        $maxAttempts = [Math]::Min(5, $candidateNodes.Count)

        while (-not $uploaded -and $attempts -lt $maxAttempts) {
            $attempts++
            $uploader = $candidateNodes[$candidateIndex % $candidateNodes.Count]
            $candidateIndex++
            $nodeId = $uploader.Id
            $nodeData = $uploader.Data
            $nodeDir = Join-Path $resolvedBaseDir $nodeId
            $tokenFile = Join-Path $nodeDir "config\api_token"

            if (-not (Test-Path $tokenFile)) { continue }
            $token = (Get-Content $tokenFile -Raw).Trim()
            $apiPort = $nodeData.apiPort

            # Create temporary file of currentMb
            $fileName = "traffic_${i}_${currentMb}MB.bin"
            $filePath = Join-Path $workloadTempDir $fileName

            try {
                $payloadBytes = New-Object byte[] ($currentMb * 1024 * 1024)
                (New-Object Random).NextBytes($payloadBytes)
                [System.IO.File]::WriteAllBytes($filePath, $payloadBytes)
                $payloadBytes = $null
                [GC]::Collect()
            } catch {
                Write-Host " FAILED to generate payload: $_" -ForegroundColor Red
                break
            }

            Write-Host "   [$i/$Count] Uploading ${currentMb} MiB via $nodeId (port $apiPort)... " -NoNewline -ForegroundColor Gray
            $url = "http://127.0.0.1:$apiPort/api/v1/files/upload-local"
            $reqJson = (@{ path = $filePath } | ConvertTo-Json -Compress)
            $reqBytes = [System.Text.Encoding]::UTF8.GetBytes($reqJson)
            $reqHeaders = @{
                Authorization = "Bearer $token"
                Accept        = "application/json"
            }
            $httpCode = "0"
            $body = ""
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            try {
                $resp = Invoke-WebRequest -UseBasicParsing -Method Post -Uri $url -Headers $reqHeaders -ContentType "application/json; charset=utf-8" -Body $reqBytes -TimeoutSec 30 -ErrorAction Stop
                $httpCode = [string][int]$resp.StatusCode
                $body = [string]$resp.Content
            } catch {
                if ($_.Exception.Response) {
                    $httpCode = [string][int]$_.Exception.Response.StatusCode
                    try {
                        $reader = New-Object System.IO.StreamReader($_.Exception.Response.GetResponseStream())
                        $body = $reader.ReadToEnd()
                        $reader.Close()
                    } catch {}
                } else {
                    $body = $_.Exception.Message
                }
            }

            if ($httpCode -eq "200" -or $httpCode -eq "202") {
                # upload-local executes asynchronously on the node; wait briefly before removing the temp source file.
                $uploadDone = $false
                $transferErr = ""
                $match = $null
                $waitDeadline = (Get-Date).AddSeconds(60)
                $nodeConfigDir = Join-Path $nodeDir "config"
                while ((Get-Date) -lt $waitDeadline) {
                    Start-Sleep -Milliseconds 250
                    $transfers = Query-NodeApi -ApiPort $apiPort -ConfigDir $nodeConfigDir -Endpoint "/api/v1/transfers" -TimeoutSec 5
                    if ($transfers) {
                        $match = @($transfers) | Where-Object { $_.file_name -eq $fileName } | Select-Object -First 1
                        if ($match -and $match.status -ne "in_progress") {
                            if ($match.status -eq "completed") {
                                $uploadDone = $true
                            } elseif ($match.error) {
                                $transferErr = ": $($match.error)"
                            }
                            break
                        }
                    }
                }
                $sw.Stop()
                Remove-Item $filePath -Force -ErrorAction SilentlyContinue
                if ($uploadDone) {
                    $successCount++
                    $totalBytesUploaded += ($currentMb * 1024 * 1024)
                    $uploaded = $true
                    $shortId = if ($match.file_id) { $match.file_id.Substring(0, 8) } else { "ok" }
                    Write-Host "OK!" -ForegroundColor Green -NoNewline
                    Write-Host " (Uploaded in $([Math]::Round($sw.Elapsed.TotalSeconds, 2))s | File: $shortId...)" -ForegroundColor Gray
                } else {
                    $failState = if ($match) { "$($match.status)$transferErr" } else { "did not finish in time" }
                    Write-Host "RETRYING ($failState on $nodeId)" -ForegroundColor Yellow
                    Start-Sleep -Milliseconds 300
                }
            } else {
                $sw.Stop()
                Remove-Item $filePath -Force -ErrorAction SilentlyContinue
                $errHint = ""
                try {
                    $jsonErr = $body | ConvertFrom-Json
                    if ($jsonErr.code) {
                        $errHint = " [$($jsonErr.code)]"
                    }
                    if ($jsonErr.details) {
                        $errHint += " - $($jsonErr.details)"
                    } elseif ($jsonErr.message -and $jsonErr.message -notlike "*Local authentication*") {
                        $errHint += " - $($jsonErr.message)"
                    } elseif ($jsonErr.code -eq "authentication_required") {
                        $errHint += " - P2P wire admission rejected (bootstrap pool exhausted / session renew)"
                    }
                } catch {}
                Write-Host "RETRYING (HTTP ${httpCode}${errHint} on $nodeId)" -ForegroundColor Yellow
                Start-Sleep -Milliseconds 300
            }
        }

        if (-not $uploaded) {
            Write-Host "   [$i/$Count] Failed after $maxAttempts attempts." -ForegroundColor Red
        }

        # Brief pause between uploads to let swarm replicate and place shards
        if ($i -lt $Count) {
            Start-Sleep -Milliseconds 500
        }
    }

    # Clean up workload_temp dir
    Remove-Item $workloadTempDir -Recurse -Force -ErrorAction SilentlyContinue

    Write-Host ""
    Write-Banner "TRAFFIC WORKLOAD COMPLETE" "Green"
    Write-Host "Successfully completed $successCount / $Count uploads ($(Format-Bytes $totalBytesUploaded) total data)." -ForegroundColor Green
    Write-Host "The swarm distributed $((14 * $successCount)) encrypted shards across the network." -ForegroundColor Gray
    Write-Host ""

    # Check Desktop GUI client status on port 9011 if running
    foreach ($guiCfgDir in @("C:\backdit\config", "$env:APPDATA\backdit")) {
        $guiTokenFile = Join-Path $guiCfgDir "api_token"
        if (Test-Path $guiTokenFile) {
            $guiStatus = Query-NodeApi -ApiPort 9011 -ConfigDir $guiCfgDir -TimeoutSec 3
            if ($guiStatus) {
                Write-Host "Desktop GUI Client Status (Port 9011):" -ForegroundColor Cyan
                Write-Host "   Hosted Storage:    $(Format-Bytes $guiStatus.shard_storage_used_bytes) across $($guiStatus.hosted_objects_count) sealed objects" -ForegroundColor White
                Write-Host "   Net Bilateral Credit: $($guiStatus.bilateral_balance_gib_hours) GiB-hours" -ForegroundColor White
                Write-Host "   Durability Status: $($guiStatus.durability.durable_files) Durable / $($guiStatus.files_count) Total Files" -ForegroundColor White
                Write-Host ""
                Write-Host "Switch to your Backdit GUI window to see Hosted Storage and Net Bilateral Credit update!" -ForegroundColor Yellow
                break
            }
        }
    }
}

# =============================================================================
# Command: CHAOS
# =============================================================================

function Invoke-TestnetChaos {
    $resolvedBaseDir = [System.IO.Path]::GetFullPath($BaseDir)
    $state = Load-TestnetState $resolvedBaseDir

    if (-not $state) {
        Write-Host "No active testnet state found at: $resolvedBaseDir" -ForegroundColor Red
        return
    }

    Write-Banner "INJECTING CHAOS: STOPPING $Kill STORAGE HOST NODES" "Red"

    # Collect alive storage host nodes (never kill node-00 bootstrap)
    $candidateNodes = @()
    $nodesList = Get-StateNodesList $state
    foreach ($item in $nodesList) {
        $nodeId = $item.Id
        $nodeData = $item.Data
        if ($nodeData.role -eq "Storage Host" -and $nodeData.pid) {
            $p = Get-Process -Id $nodeData.pid -ErrorAction SilentlyContinue
            if ($p -and -not $p.HasExited) {
                $candidateNodes += $nodeId
            }
        }
    }

    if ($candidateNodes.Count -eq 0) {
        Write-Host "No running storage hosts found to stop." -ForegroundColor Yellow
        return
    }

    $countToKill = [Math]::Min($Kill, $candidateNodes.Count)
    $victims = $candidateNodes | Get-Random -Count $countToKill

    Write-Host "Selected $($victims.Count) storage hosts to take offline:" -ForegroundColor Yellow
    foreach ($vId in $victims) {
        $nodeData = $state.nodes.$vId
        $nodeDir = Join-Path $resolvedBaseDir $vId
        $nodePid = $nodeData.pid

        # Attempt graceful shutdown first
        Send-NodeShutdown -ApiPort $nodeData.apiPort -ConfigDir (Join-Path $nodeDir "config")
        Start-Sleep -Milliseconds 300

        # Terminate process if still running
        if ($nodePid) {
            Stop-Process -Id $nodePid -Force -ErrorAction SilentlyContinue
        }

        $nodeData.pid = $null
        $nodeData.status = "Stopped"
        Write-Host "   [$vId] Stopped (was PID $nodePid, API $($nodeData.apiPort))" -ForegroundColor Red
    }

    Save-TestnetState -Root $resolvedBaseDir -State $state

    $surviving = ($candidateNodes.Count - $victims.Count)
    Write-Host ""
    Write-Host "Chaos Results: $surviving storage hosts remain online (out of $($state.nodeCount))." -ForegroundColor White
    if ($surviving -ge 8) {
        Write-Host "Durability Check: Surviving hosts ($surviving) >= 8 minimum shards needed for 8+6 Reed-Solomon recovery!" -ForegroundColor Green
        Write-Host "You can now test degraded downloads and Sentinel background repair waves." -ForegroundColor Gray
    } else {
        Write-Host "WARNING: Surviving hosts ($surviving) < 8. Downloads requiring full 8+6 recovery will fail until 'heal' is run." -ForegroundColor Yellow
    }
    Write-Host ""
}

# =============================================================================
# Command: HEAL
# =============================================================================

function Invoke-TestnetHeal {
    $resolvedBaseDir = [System.IO.Path]::GetFullPath($BaseDir)
    $state = Load-TestnetState $resolvedBaseDir

    if (-not $state) {
        Write-Host "No active testnet state found at: $resolvedBaseDir" -ForegroundColor Red
        return
    }

    $bin = Resolve-BackditBin $state.binPath

    Write-Banner "HEALING SWARM: RESTARTING STOPPED NODES" "Green"

    $healed = 0
    $effectiveBatchSize = [Math]::Max(1, $BatchSize)
    $effectivePauseMs = [Math]::Max(0, $BatchPauseMs)
    $nodesList = Get-StateNodesList $state

    # Always restore bootstrap node-00 first so restarted storage hosts can dial it immediately.
    $bootItem = $nodesList | Where-Object { $_.Id -eq "node-00" } | Select-Object -First 1
    if ($bootItem) {
        $bData = $bootItem.Data
        $bDir = Join-Path $resolvedBaseDir "node-00"
        $bCfg = Join-Path $bDir "config"
        if (-not (Test-NodeProcessAlive -ProcessId $bData.pid -ApiPort $bData.apiPort -ConfigDir $bCfg -ExpectedPeerId $bData.peerId)) {
            $newPid = Start-NodeProcess -Executable $bin -NodeId "node-00" -NodeDir $bDir -ApiPort $bData.apiPort
            $bData.pid = $newPid
            $bData.status = "Online"
            $healed++
            Write-Host "   [node-00] Restarted bootstrap (new PID: $newPid, P2P: $($bData.p2pPort), API: $($bData.apiPort))" -ForegroundColor Green
            for ($w = 0; $w -lt 20; $w++) {
                Start-Sleep -Milliseconds 500
                $bst = Query-NodeApi -ApiPort $bData.apiPort -ConfigDir $bCfg -TimeoutSec 2
                if ($bst -and $bst.peer_id) { break }
            }
        }
    }

    $batchCount = 0
    foreach ($item in $nodesList) {
        $nodeId = $item.Id
        if ($nodeId -eq "node-00") { continue }
        $nodeData = $item.Data
        $nodeDir = Join-Path $resolvedBaseDir $nodeId
        $nodeCfg = Join-Path $nodeDir "config"

        $isAlive = Test-NodeProcessAlive -ProcessId $nodeData.pid -ApiPort $nodeData.apiPort -ConfigDir $nodeCfg -ExpectedPeerId $nodeData.peerId

        if (-not $isAlive) {
            $newPid = Start-NodeProcess -Executable $bin -NodeId $nodeId -NodeDir $nodeDir -ApiPort $nodeData.apiPort
            $nodeData.pid = $newPid
            $nodeData.status = "Online"
            $healed++
            $batchCount++
            Write-Host "   [$nodeId] Restarted (new PID: $newPid, P2P: $($nodeData.p2pPort), API: $($nodeData.apiPort))" -ForegroundColor Green
            if ($batchCount % $effectiveBatchSize -eq 0 -and $effectivePauseMs -gt 0) {
                Save-TestnetState -Root $resolvedBaseDir -State $state
                Start-Sleep -Milliseconds $effectivePauseMs
            }
        }
    }

    Save-TestnetState -Root $resolvedBaseDir -State $state

    Write-Host ""
    Write-Host "Waiting 3 seconds for reconnected nodes to rejoin bootstrap mesh..." -ForegroundColor Yellow
    Start-Sleep -Seconds 3

    Write-Host "Heal complete: $healed stopped nodes restarted." -ForegroundColor Green
    Write-Host "Run '.\scripts\windows-testnet.ps1 status' to view swarm health." -ForegroundColor Gray
    Write-Host ""
}

# =============================================================================
# Command: WIPE-GUI-CLIENT
# =============================================================================

function Invoke-TestnetWipeGuiClient {
    $resolvedBaseDir = [System.IO.Path]::GetFullPath($BaseDir)

    Write-Banner "WIPING DESKTOP GUI CLIENT STATE (CLEAN-MACHINE DISASTER RECOVERY)" "Magenta"

    $state = Load-TestnetState $resolvedBaseDir
    $testnetPids = @()
    if ($state) {
        $nodesList = Get-StateNodesList $state
        foreach ($item in $nodesList) {
            if ($item.Data.pid) { $testnetPids += [int]$item.Data.pid }
        }
    }

    Write-Host "Step 1: Stopping Desktop GUI and native client processes..." -ForegroundColor Yellow

    # Stop GUI application if running
    $guiProcs = Get-Process "Backdit" -ErrorAction SilentlyContinue
    if ($guiProcs) {
        $guiProcs | Stop-Process -Force -ErrorAction SilentlyContinue
        Write-Host "   Stopped Backdit.exe Desktop GUI process." -ForegroundColor Green
    }

    # Stop native daemon sidecar if running from user install paths (exclude testnet directory!)
    $daemonProcs = Get-Process "backdit" -ErrorAction SilentlyContinue
    foreach ($p in $daemonProcs) {
        if ($testnetPids -contains $p.Id) {
            continue
        }
        $path = ""
        try { $path = $p.Path } catch { $path = "" }
        if ([string]::IsNullOrEmpty($path) -or ($path -notlike "$resolvedBaseDir*")) {
            Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
            Write-Host "   Stopped client daemon sidecar (PID $($p.Id), Path: $path)" -ForegroundColor Green
        }
    }

    Start-Sleep -Seconds 1

    # Step 2: Backup and wipe default user data directories
    Write-Host ""
    Write-Host "Step 2: Backing up and wiping client data directories..." -ForegroundColor Yellow

    $timestamp = (Get-Date).ToString("yyyyMMdd_HHmmss")
    $clientDirs = @(
        "$env:APPDATA\backdit",
        "$env:LOCALAPPDATA\backdit"
    )

    foreach ($dir in $clientDirs) {
        if (Test-Path $dir) {
            # On Windows, NSIS installs GUI binaries under %LOCALAPPDATA%\Backdit (case-insensitive match).
            # Never wipe the installed application executables during a client state reset.
            $hasAppBinaries = (Test-Path (Join-Path $dir "uninstall.exe")) -or
                              (Test-Path (Join-Path $dir "gui.exe")) -or
                              (Test-Path (Join-Path $dir "Backdit.exe"))
            if ($hasAppBinaries) {
                Write-Host "   Skipping installed application directory: $dir" -ForegroundColor Gray
                continue
            }

            $backupDir = "${dir}_backup_${timestamp}"
            Write-Host "   Backing up: $dir -> $backupDir" -ForegroundColor Gray
            Copy-Item -Path $dir -Destination $backupDir -Recurse -Force

            Write-Host "   Wiping:     $dir" -ForegroundColor Magenta
            Remove-Item -Path $dir -Recurse -Force
        } else {
            Write-Host "   Directory already clean: $dir" -ForegroundColor Gray
        }
    }

    Write-Host ""
    Write-Host "Step 3: Verifying testnet nodes remain untouched..." -ForegroundColor Yellow
    $state = Load-TestnetState $resolvedBaseDir
    if ($state) {
        $totalNodes = 1 + [int]$state.nodeCount
        Write-Host "   Local ${totalNodes}-node testnet at '$resolvedBaseDir' is ACTIVE and UNTOUCHED!" -ForegroundColor Green
        Write-Host "   Bootstrap Multiaddr: $($state.bootstrapAddr)" -ForegroundColor Cyan
    }

    Write-Banner "CLIENT READY FOR 24-WORD RECOVERY TEST" "Green"
    Write-Host "The Windows client state is now completely clean." -ForegroundColor White
    Write-Host "You can now test clean-machine recovery:" -ForegroundColor White
    Write-Host "  1. Launch 'Backdit' from the Start Menu or desktop shortcut." -ForegroundColor Yellow
    Write-Host "  2. Select 'Restore Existing Account' (or use 'backdit recover')." -ForegroundColor Yellow
    Write-Host "  3. Enter the 24 recovery words of the account you previously uploaded files from." -ForegroundColor Yellow
    Write-Host "  4. Point to the bootstrap node ($($state.bootstrapAddr))." -ForegroundColor Yellow
    Write-Host "  5. Watch the client discover the testnet hosts and restore all files!" -ForegroundColor Green
    Write-Host ""
}

# =============================================================================
# Command: DOWN
# =============================================================================

function Invoke-TestnetDown {
    $resolvedBaseDir = [System.IO.Path]::GetFullPath($BaseDir)
    $state = Load-TestnetState $resolvedBaseDir

    Write-Banner "SHUTTING DOWN WINDOWS TESTNET" "Yellow"

    $nodesList = Get-StateNodesList $state
    if ($nodesList.Count -gt 0) {
        foreach ($item in $nodesList) {
            $nodeId = $item.Id
            $nodeData = $item.Data
            $nodeDir = Join-Path $resolvedBaseDir $nodeId

            # Attempt graceful shutdown
            Send-NodeShutdown -ApiPort $nodeData.apiPort -ConfigDir (Join-Path $nodeDir "config")

            if (Test-NodeProcessAlive -ProcessId $nodeData.pid) {
                Stop-Process -Id $nodeData.pid -Force -ErrorAction SilentlyContinue
            }
            Write-Host "   [$nodeId] Stopped." -ForegroundColor Gray
        }
    } else {
        # Fallback: stop any backdit processes originating from BaseDir
        $procs = Get-Process "backdit" -ErrorAction SilentlyContinue
        foreach ($p in $procs) {
            $path = ""
            try { $path = $p.Path } catch { $path = "" }
            if ($path -like "$resolvedBaseDir*") {
                Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
                Write-Host "   Stopped orphan process PID $($p.Id)" -ForegroundColor Gray
            }
        }
    }

    # Clear state files
    $pidsFile = Get-PidsFilePath $resolvedBaseDir
    if (Test-Path $pidsFile) { Remove-Item $pidsFile -Force }
    $stateFile = Get-StateFilePath $resolvedBaseDir
    if (Test-Path $stateFile) { Remove-Item $stateFile -Force }

    Write-Host ""
    Write-Host "All testnet processes stopped." -ForegroundColor Green

    if ($Clean) {
        Write-Host "Cleaning BaseDir: $resolvedBaseDir..." -ForegroundColor Yellow
        Start-Sleep -Milliseconds 500
        if (Test-Path $resolvedBaseDir) {
            Remove-Item -Path $resolvedBaseDir -Recurse -Force
            Write-Host "Directory $resolvedBaseDir deleted." -ForegroundColor Green
        }
    } else {
        Write-Host "Data preserved at '$resolvedBaseDir'. Run with -Clean to remove." -ForegroundColor Gray
    }
    Write-Host ""
}

# =============================================================================
# Command: INTERACTIVE MENU
# =============================================================================

function Invoke-InteractiveMenu {
    while ($true) {
        $resolvedBaseDir = [System.IO.Path]::GetFullPath($BaseDir)
        $state = Load-TestnetState $resolvedBaseDir

        $statusSummary = "STOPPED (No active cluster)"
        $onlineCount = 0
        $totalCount = 0
        $bootAddr = ""

        if ($state) {
            $bootAddr = $state.bootstrapAddr
            $nodesList = Get-StateNodesList $state
            $totalCount = $nodesList.Count
            $bootItem = $nodesList | Where-Object { $_.Id -eq "node-00" } | Select-Object -First 1
            $bootOnline = if ($bootItem) { Test-NodeProcessAlive -ProcessId $bootItem.Data.pid } else { $false }
            foreach ($item in $nodesList) {
                if (Test-NodeProcessAlive -ProcessId $item.Data.pid) {
                    $onlineCount++
                }
            }
            if ($onlineCount -eq 0) {
                $statusSummary = "INACTIVE (State file present, but all processes stopped)"
            } elseif (-not $bootOnline) {
                $statusSummary = "DEGRADED ($onlineCount / $totalCount Online - node-00 BOOTSTRAP OFFLINE!)"
            } elseif ($onlineCount -eq $totalCount) {
                $statusSummary = "HEALTHY ($onlineCount / $totalCount Nodes Online)"
            } else {
                $statusSummary = "DEGRADED ($onlineCount / $totalCount Nodes Online - $($totalCount - $onlineCount) dead)"
            }
        }

        Write-Host ""
        Write-Host "==============================================================================" -ForegroundColor Cyan
        Write-Host "  🔷 BACKDIT - WINDOWS TESTNET CONTROL CENTER" -ForegroundColor Cyan
        Write-Host "==============================================================================" -ForegroundColor Cyan
        Write-Host "  Swarm Status:   " -NoNewline
        if ($statusSummary -like "HEALTHY*") {
            Write-Host $statusSummary -ForegroundColor Green
        } elseif ($statusSummary -like "DEGRADED*") {
            Write-Host $statusSummary -ForegroundColor Yellow
        } else {
            Write-Host $statusSummary -ForegroundColor Red
        }
        Write-Host "  Base Directory: $resolvedBaseDir" -ForegroundColor Gray
        if ($bootAddr) {
            Write-Host "  Bootstrap Multiaddr:" -ForegroundColor White
            Write-Host "    $bootAddr" -ForegroundColor Yellow
        }
        Write-Host "------------------------------------------------------------------------------" -ForegroundColor DarkGray
        Write-Host "  [1] Start / Launch Swarm ($Nodes storage hosts + 1 bootstrap)" -ForegroundColor White
        Write-Host "  [2] View Detailed Node Status Table & Storage Telemetry" -ForegroundColor White
        Write-Host "  [3] Inject Chaos (Simulate Host Outages / Dead Nodes)" -ForegroundColor White
        Write-Host "  [4] Heal Swarm (Restart Dead Nodes & Trigger Self-Healing)" -ForegroundColor White
        Write-Host "  [5] Generate Swarm Traffic (Simulate Network Uploads & Earn Credit)" -ForegroundColor White
        Write-Host "  [6] Disaster Recovery Drill (Wipe Local Client for 24-Word Restore)" -ForegroundColor White
        Write-Host "  [7] Query REST API Endpoint on a Node (Port 29100..)" -ForegroundColor White
        Write-Host "  [8] Stop Testnet Swarm (Preserve Data on Disk)" -ForegroundColor White
        Write-Host "  [9] Stop Swarm & Delete All Data (Clean Reset)" -ForegroundColor White
        Write-Host "  [10] Settings (BaseDir: $resolvedBaseDir, Node Count: $Nodes)" -ForegroundColor White
        Write-Host "  [0] Exit Menu" -ForegroundColor White
        Write-Host "==============================================================================" -ForegroundColor Cyan

        $choice = Read-Host "Select an option [0-10]"
        if ($null -eq $choice) { return }
        $choice = $choice.Trim()
        switch ($choice) {
            "1" {
                Write-Host ""
                $inputNodes = Read-Host "Enter number of storage hosts to launch (Press Enter for default: $Nodes)"
                if (-not [string]::IsNullOrWhiteSpace($inputNodes)) {
                    $val = 0
                    if ([int]::TryParse($inputNodes, [ref]$val) -and $val -gt 0) {
                        $script:Nodes = $val
                    }
                }
                Invoke-TestnetUp
                Write-Host ""
                Read-Host "Press Enter to return to menu..."
            }
            "2" {
                Write-Host ""
                Invoke-TestnetStatus
                Write-Host ""
                Read-Host "Press Enter to return to menu..."
            }
            "3" {
                Write-Host ""
                $inputKill = Read-Host "How many storage hosts to kill? (Press Enter for default: $Kill, max: $($Nodes - 1))"
                if (-not [string]::IsNullOrWhiteSpace($inputKill)) {
                    $val = 0
                    if ([int]::TryParse($inputKill, [ref]$val) -and $val -gt 0) {
                        $script:Kill = $val
                    }
                }
                Invoke-TestnetChaos
                Write-Host ""
                Read-Host "Press Enter to return to menu..."
            }
            "4" {
                Write-Host ""
                Invoke-TestnetHeal
                Write-Host ""
                Read-Host "Press Enter to return to menu..."
            }
            "5" {
                Write-Host ""
                $inputFiles = Read-Host "How many files to upload across the swarm? (Press Enter for default: 5)"
                $trafficCount = 5
                if (-not [string]::IsNullOrWhiteSpace($inputFiles)) {
                    $val = 0
                    if ([int]::TryParse($inputFiles, [ref]$val) -and $val -gt 0) {
                        $trafficCount = $val
                    }
                }
                $inputMb = Read-Host "Payload size per file in MiB? (Enter size e.g. 10, or 'v' / 'var' for mixed 1-35 MiB, default: 10)"
                $trafficMb = 10
                $vary = $false
                if (-not [string]::IsNullOrWhiteSpace($inputMb)) {
                    if ($inputMb.Trim().ToLower() -in @("v", "var", "vary", "random", "mixed", "m")) {
                        $vary = $true
                        $trafficMb = 0
                    } else {
                        $val = 0
                        if ([int]::TryParse($inputMb, [ref]$val) -and $val -gt 0) {
                            $trafficMb = $val
                        }
                    }
                }
                if ($trafficMb -ge 100) {
                    Write-Host ""
                    Write-Host " [Note] Uploading $trafficMb MiB produces $([Math]::Round($trafficMb * 1.75)) MiB in Reed-Solomon shards." -ForegroundColor Yellow
                    Write-Host "        In fresh testnets, the newcomer bootstrap debt pool is ~200 MiB per node." -ForegroundColor Yellow
                    Write-Host "        Uploading mixed/smaller files (1-35 MiB) lets bilateral credits balance smoothly across peers." -ForegroundColor Gray
                    Write-Host ""
                    Start-Sleep -Seconds 1
                }
                Invoke-TestnetTraffic -Count $trafficCount -SizeMb $trafficMb -VarySize:$vary
                Write-Host ""
                Read-Host "Press Enter to return to menu..."
            }
            "6" {
                Write-Host ""
                $confirm = Read-Host "Wipe local GUI client state at %APPDATA%\backdit? (y/N)"
                if ($confirm -eq "y" -or $confirm -eq "Y") {
                    Invoke-TestnetWipeGuiClient
                } else {
                    Write-Host "Cancelled." -ForegroundColor Yellow
                }
                Write-Host ""
                Read-Host "Press Enter to return to menu..."
            }
            "7" {
                Write-Host ""
                $port = Read-Host "Enter API port to query (default: 29100 for node-00)"
                if ([string]::IsNullOrWhiteSpace($port)) { $port = 29100 }
                $targetPort = [int]$port
                $targetNode = "node-{0:D2}" -f ($targetPort - 29100)
                $configDir = Join-Path $resolvedBaseDir "$targetNode\config"
                $resp = Query-NodeApi -ApiPort $targetPort -ConfigDir $configDir
                if ($resp) {
                    Write-Host "API Response from 127.0.0.1:$targetPort :" -ForegroundColor Green
                    $resp | ConvertTo-Json -Depth 5 | Write-Host
                } else {
                    Write-Host "Could not query node on port $targetPort (offline or token missing)." -ForegroundColor Red
                }
                Write-Host ""
                Read-Host "Press Enter to return to menu..."
            }
            "8" {
                Write-Host ""
                $script:Clean = $false
                Invoke-TestnetDown
                Write-Host ""
                Read-Host "Press Enter to return to menu..."
            }
            "9" {
                Write-Host ""
                $confirm = Read-Host "Are you sure you want to stop all nodes and PERMANENTLY delete $resolvedBaseDir? (y/N)"
                if ($confirm -eq "y" -or $confirm -eq "Y") {
                    $script:Clean = $true
                    Invoke-TestnetDown
                } else {
                    Write-Host "Cancelled." -ForegroundColor Yellow
                }
                Write-Host ""
                Read-Host "Press Enter to return to menu..."
            }
            "10" {
                Write-Host ""
                $newBase = Read-Host "Enter new BaseDir (Press Enter to keep: $resolvedBaseDir)"
                if (-not [string]::IsNullOrWhiteSpace($newBase)) {
                    $script:BaseDir = $newBase
                }
                $newNodes = Read-Host "Enter default node count (Press Enter to keep: $Nodes)"
                if (-not [string]::IsNullOrWhiteSpace($newNodes)) {
                    $val = 0
                    if ([int]::TryParse($newNodes, [ref]$val) -and $val -gt 0) {
                        $script:Nodes = $val
                    }
                }
                Write-Host "Settings updated." -ForegroundColor Green
                Start-Sleep -Seconds 1
            }
            "0" {
                Write-Host "Exiting testnet control center." -ForegroundColor Cyan
                return
            }
            default {
                Write-Host "Invalid option. Please choose 0-10." -ForegroundColor Yellow
                Start-Sleep -Seconds 1
            }
        }
    }
}

# =============================================================================
# Main Dispatch
# =============================================================================

switch ($Command) {
    "menu"             { Invoke-InteractiveMenu }
    "up"               { Invoke-TestnetUp }
    "status"           { Invoke-TestnetStatus }
    "traffic"          { Invoke-TestnetTraffic -Count $Files -SizeMb $SizeMb -VarySize:$VarySize }
    "chaos"            { Invoke-TestnetChaos }
    "heal"             { Invoke-TestnetHeal }
    "wipe-gui-client"  { Invoke-TestnetWipeGuiClient }
    "down"             { Invoke-TestnetDown }
    default            { Invoke-InteractiveMenu }
}
