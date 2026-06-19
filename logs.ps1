#Requires -RunAsAdministrator

param(
    [int]$DaysBack = 30,
    [int]$MaxEvents = 5000
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

# ==========================================================
# MINI-SOC - EXPORT LOGS WINDOWS V2
# Security / System / PowerShell / Defender
# ==========================================================

$OutputDir = Join-Path $PSScriptRoot "logs"

if (-not (Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

function Write-Info {
    param([string]$Message)
    Write-Host "[*] $Message" -ForegroundColor Cyan
}

function Write-OK {
    param([string]$Message)
    Write-Host "[+] $Message" -ForegroundColor Green
}

function Write-Warn {
    param([string]$Message)
    Write-Host "[!] $Message" -ForegroundColor Yellow
}

function Write-Err {
    param([string]$Message)
    Write-Host "[-] $Message" -ForegroundColor Red
}

function Test-LogExists {
    param([string]$LogName)

    try {
        $null = Get-WinEvent -ListLog $LogName -ErrorAction Stop
        return $true
    } catch {
        return $false
    }
}

function Get-EventDataMap {
    param($Event)

    $map = @{}

    try {
        [xml]$xml = $Event.ToXml()

        $index = 0
        foreach ($data in $xml.Event.EventData.Data) {
            $name = $data.Name

            if ([string]::IsNullOrWhiteSpace($name)) {
                $name = "Data$index"
            }

            $value = $data.'#text'
            $map[$name] = $value
            $index++
        }
    } catch {
        # Ignore XML parsing errors
    }

    return $map
}

function Get-MapValue {
    param(
        [hashtable]$Map,
        [string[]]$Keys
    )

    foreach ($key in $Keys) {
        if ($Map.ContainsKey($key)) {
            return $Map[$key]
        }
    }

    return ""
}

function Convert-EventToRow {
    param(
        $Event,
        [string]$LogName,
        [string]$CollectionMode
    )

    $eventData = Get-EventDataMap -Event $Event

    $message = ""
    try {
        $message = $Event.Message
        if ($null -eq $message) {
            $message = ""
        }
    } catch {
        $message = ""
    }

    $message = ($message -replace "`r|`n", " " -replace "\s+", " ").Trim()

    if ($message.Length -gt 3000) {
        $message = $message.Substring(0, 3000) + " [TRUNCATED]"
    }

    $targetUser = Get-MapValue -Map $eventData -Keys @(
        "TargetUserName",
        "SubjectUserName",
        "AccountName",
        "TargetAccount"
    )

    $sourceIp = Get-MapValue -Map $eventData -Keys @(
        "IpAddress",
        "SourceAddress",
        "ClientAddress"
    )

    $logonType = Get-MapValue -Map $eventData -Keys @(
        "LogonType"
    )

    $processName = Get-MapValue -Map $eventData -Keys @(
        "ProcessName",
        "NewProcessName",
        "Application"
    )

    $commandLine = Get-MapValue -Map $eventData -Keys @(
        "CommandLine",
        "ScriptBlockText"
    )

    $threatName = Get-MapValue -Map $eventData -Keys @(
        "Threat Name",
        "ThreatName",
        "Threat"
    )

    $eventDataJson = ""
    try {
        $eventDataJson = ($eventData | ConvertTo-Json -Compress -Depth 4)
    } catch {
        $eventDataJson = ""
    }

    [PSCustomObject]@{
        timestamp       = $Event.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
        log_name        = $LogName
        event_id        = $Event.Id
        level           = $Event.LevelDisplayName
        provider        = $Event.ProviderName
        computer        = $Event.MachineName
        record_id       = $Event.RecordId
        user_id         = if ($Event.UserId) { $Event.UserId.Value } else { "" }
        target_user     = $targetUser
        source_ip       = $sourceIp
        logon_type      = $logonType
        process_name    = $processName
        command_line    = $commandLine
        threat_name     = $threatName
        collection_mode = $CollectionMode
        message         = $message
        event_data_json = $eventDataJson
    }
}

function Export-Log {
    param(
        [string]$LogName,
        [string]$OutputFile,
        [int[]]$EventIds
    )

    $OutputPath = Join-Path $OutputDir $OutputFile

    Write-Info "Lecture du journal : $LogName"

    if (-not (Test-LogExists -LogName $LogName)) {
        Write-Warn "Journal introuvable : $LogName"
        @() | Export-Csv -Path $OutputPath -NoTypeInformation -Encoding UTF8
        return 0
    }

    $startTime = (Get-Date).AddDays(-$DaysBack)

    $events = @()
    $mode = "filtered"

    try {
        $filter = @{
            LogName   = $LogName
            StartTime = $startTime
        }

        if ($EventIds.Count -gt 0) {
            $filter["Id"] = $EventIds
        }

        $events = @(Get-WinEvent -FilterHashtable $filter -MaxEvents $MaxEvents -ErrorAction SilentlyContinue)
    } catch {
        Write-Warn "Erreur filtre sur $LogName : $($_.Exception.Message)"
    }

    if ($events.Count -eq 0) {
        Write-Warn "Aucun événement filtré trouvé dans $LogName. Export des derniers événements non filtrés..."
        $mode = "fallback_all"

        try {
            $filterFallback = @{
                LogName   = $LogName
                StartTime = $startTime
            }

            $events = @(Get-WinEvent -FilterHashtable $filterFallback -MaxEvents $MaxEvents -ErrorAction SilentlyContinue)
        } catch {
            Write-Warn "Erreur fallback sur $LogName : $($_.Exception.Message)"
            $events = @()
        }
    }

    if ($events.Count -eq 0) {
        Write-Warn "Aucun événement exporté depuis $LogName"
        @() | Export-Csv -Path $OutputPath -NoTypeInformation -Encoding UTF8
        return 0
    }

    $rows = foreach ($event in $events) {
        Convert-EventToRow -Event $event -LogName $LogName -CollectionMode $mode
    }

    $rows | Export-Csv -Path $OutputPath -NoTypeInformation -Encoding UTF8

    Write-OK "$($rows.Count) événements exportés vers $OutputPath"
    return $rows.Count
}

Clear-Host
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " MINI-SOC - EXPORT LOGS WINDOWS V2" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

Write-Info "Dossier de sortie : $OutputDir"
Write-Info "Période analysée : $DaysBack jours"
Write-Info "Maximum par journal : $MaxEvents événements"
Write-Host ""

# ==========================================================
# Event IDs utiles SOC
# ==========================================================

$SecurityIds = @(
    4624, # Connexion réussie
    4625, # Échec de connexion
    4634, # Déconnexion
    4647, # Logoff utilisateur
    4648, # Connexion avec identifiants explicites
    4672, # Privilèges spéciaux attribués
    4688, # Création de processus
    4697, # Service installé
    4698, # Tâche planifiée créée
    4699, # Tâche planifiée supprimée
    4702, # Tâche planifiée modifiée
    4720, # Compte créé
    4722, # Compte activé
    4725, # Compte désactivé
    4726, # Compte supprimé
    4732, # Ajout à un groupe local
    4733, # Retrait d'un groupe local
    4740, # Compte verrouillé
    4771, # Kerberos pre-auth failed
    4776, # NTLM authentication
    1102  # Journal d'audit effacé
)

$SystemIds = @(
    7034, 7035, 7036,
    7040, 7045,
    7022, 7023, 7024, 7026
)

$PowerShellIds = @(
    400, 403, 600, 800,
    4100, 4101, 4102, 4103, 4104, 4105, 4106
)

$DefenderIds = @(
    1000, 1001, 1002, 1005, 1006, 1008,
    1010, 1011, 1013, 1015, 1016,
    1116, # Malware détecté
    1117, # Action effectuée
    1118, # Action non critique
    1119, # Action critique
    2001, 2003, 2004,
    5001, # Protection désactivée
    5004, # Configuration modifiée
    5007, # Paramètre modifié
    5010, 5012
)

$stats = @{}

# ==========================================================
# Export des journaux principaux
# ==========================================================

$stats["Security"] = Export-Log `
    -LogName "Security" `
    -OutputFile "security.csv" `
    -EventIds $SecurityIds

$stats["System"] = Export-Log `
    -LogName "System" `
    -OutputFile "system.csv" `
    -EventIds $SystemIds

$stats["PowerShell Operational"] = Export-Log `
    -LogName "Microsoft-Windows-PowerShell/Operational" `
    -OutputFile "powershell_operational.csv" `
    -EventIds $PowerShellIds

$stats["Windows PowerShell"] = Export-Log `
    -LogName "Windows PowerShell" `
    -OutputFile "powershell_classic.csv" `
    -EventIds $PowerShellIds

$stats["Defender Operational"] = Export-Log `
    -LogName "Microsoft-Windows-Windows Defender/Operational" `
    -OutputFile "defender_operational.csv" `
    -EventIds $DefenderIds

# ==========================================================
# Export état Defender si disponible
# ==========================================================

try {
    $defStatus = Get-MpComputerStatus -ErrorAction Stop

    $defStatus | Select-Object `
        AMServiceEnabled,
        AntivirusEnabled,
        AntispywareEnabled,
        RealTimeProtectionEnabled,
        BehaviorMonitorEnabled,
        IoavProtectionEnabled,
        NISEnabled,
        FullScanAge,
        QuickScanAge,
        AntivirusSignatureLastUpdated |
    Export-Csv -Path (Join-Path $OutputDir "defender_status.csv") -NoTypeInformation -Encoding UTF8

    Write-OK "État Windows Defender exporté vers defender_status.csv"
} catch {
    Write-Warn "Impossible d'exporter l'état Defender. Defender peut être absent ou désactivé."
}

# ==========================================================
# Résumé
# ==========================================================

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " RAPPORT D'EXPORT" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

$total = 0

foreach ($key in $stats.Keys) {
    $count = $stats[$key]
    $total += $count

    if ($count -gt 0) {
        Write-Host ("{0,-25} : {1,6} événements" -f $key, $count) -ForegroundColor Green
    } else {
        Write-Host ("{0,-25} : {1,6} événements" -f $key, $count) -ForegroundColor DarkGray
    }
}

Write-Host ""
Write-Host "TOTAL : $total événements exportés" -ForegroundColor Cyan
Write-Host ""
Write-Host "Fichiers générés dans : $OutputDir" -ForegroundColor Yellow

Get-ChildItem $OutputDir -Filter *.csv | ForEach-Object {
    $size = "{0:N1} KB" -f ($_.Length / 1KB)
    Write-Host ("- {0,-35} {1,10}" -f $_.Name, $size) -ForegroundColor Gray
}

Write-Host ""
Write-OK "Export terminé."
Write-Host "Tu peux maintenant lancer ton script Python d'analyse SOC."