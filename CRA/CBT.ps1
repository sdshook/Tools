# Cyber Breach Triage Script
# Created by Shane Shook (c) 2025
# runAs administrator
# PowerShell.exe -ExecutionPolicy bypass -WindowStyle hidden -File (path to script)

# This script produces useful information to identify Hosts of Interest for examination after suspected breach.
# Match SHA1 signatures of binaries, DNS addresses, or IP addresses to known bad or suspicious threat information.
# Correlate low frequency process commands to suspicious activities; and improper users by host to activities.

# COMPATIBILITY: This script supports Windows 2000 through modern Windows versions
# - Uses Get-CimInstance when available (PowerShell 3.0+/Windows Vista+), falls back to Get-WmiObject
# - Uses Get-NetTCPConnection/Get-NetUDPEndpoint when available (PowerShell 3.0+/Windows 8+), falls back to netstat parsing
# - Uses Get-FileHash when available (PowerShell 4.0+), falls back to .NET Framework cryptography classes
# - Handles PowerShell version differences for Export-Csv parameters and process username retrieval

try { Clear-Host } catch { }
$localpath = '.' #update path to a preferred output location

# Detect PowerShell and Windows versions for compatibility
try {
    $PSVersion = if ($PSVersionTable -and $PSVersionTable.PSVersion) { $PSVersionTable.PSVersion.Major } else { 1 }
} catch {
    $PSVersion = 1  # Assume PowerShell 1.0 if PSVersionTable doesn't exist
}

try {
    $WinVersion = [System.Environment]::OSVersion.Version
} catch {
    # Fallback for very old systems
    $WinVersion = New-Object System.Version(5, 0)  # Assume Windows 2000
}

function Test-CommandAvailable {
    param([string]$Name)
    try {
        return [bool](Get-Command $Name -ErrorAction SilentlyContinue)
    } catch {
        return $false
    }
}

$HasCim         = (Test-CommandAvailable 'Get-CimInstance') -and $PSVersion -ge 3 -and $WinVersion.Major -ge 6
$HasWmi         = Test-CommandAvailable 'Get-WmiObject'
$HasNetCmdlets  = (Test-CommandAvailable 'Get-NetTCPConnection') -and (Test-CommandAvailable 'Get-NetUDPEndpoint')

# Epoch conversion that does not depend on Get-Date -UFormat or the current locale
$Epoch = New-Object System.DateTime(1970, 1, 1, 0, 0, 0, [System.DateTimeKind]::Utc)
function ConvertTo-UnixTime {
    param($Date)
    try {
        return [int][Math]::Floor((([datetime]$Date).ToUniversalTime() - $Epoch).TotalSeconds)
    } catch {
        return 0
    }
}

# Backwards-compatible wrapper functions
function Get-CompatibleProcess {
    try {
        if ($PSVersion -ge 4) {
            # Requires elevation; throws when not elevated and falls through to the plain call
            Get-Process -IncludeUserName -ErrorAction Stop
        } else {
            Get-Process -ErrorAction SilentlyContinue
        }
    } catch {
        Get-Process -ErrorAction SilentlyContinue
    }
}

function Get-CompatibleWMIClass {
    param([string]$ClassName)

    if ($HasCim) {
        try {
            return Get-CimInstance -ClassName $ClassName -ErrorAction Stop
        } catch {
            Write-Warning "Get-CimInstance $ClassName failed: $($_.Exception.Message)"
        }
    }
    if ($HasWmi) {
        try {
            return Get-WmiObject -Class $ClassName -ErrorAction Stop
        } catch {
            Write-Warning "Get-WmiObject $ClassName failed: $($_.Exception.Message)"
        }
    }
    return @()
}

function Get-CompatibleWMIProcess { Get-CompatibleWMIClass -ClassName 'Win32_Process' }
function Get-CompatibleService    { Get-CompatibleWMIClass -ClassName 'Win32_Service' }

# Calls a Win32_Process method on either a WMI object (has the method) or a CIM instance (needs Invoke-CimMethod)
function Invoke-ProcessMethod {
    param($ProcessObject, [string]$MethodName)

    if (-not $ProcessObject) { return $null }
    try {
        $method = $ProcessObject.PSObject.Methods[$MethodName]
        if ($method) {
            return $method.Invoke()
        }
        return Invoke-CimMethod -InputObject $ProcessObject -MethodName $MethodName -ErrorAction Stop
    } catch {
        return $null
    }
}

function Get-CompatibleFileHash {
    param(
        [string]$Path,
        [string]$Algorithm = "SHA1"
    )

    if (-not $Path) { return "" }
    if (-not (Test-Path -LiteralPath $Path)) { return "" }

    try {
        # Try modern Get-FileHash first (PowerShell 4.0+)
        if ($PSVersion -ge 4) {
            return (Get-FileHash -LiteralPath $Path -Algorithm $Algorithm -ErrorAction Stop).Hash
        }
    } catch { }

    $hasher = $null
    $fileStream = $null
    try {
        # Fallback to .NET Framework methods for older systems
        if ($Algorithm -eq "SHA1") {
            $hasher = [System.Security.Cryptography.SHA1]::Create()
        } elseif ($Algorithm -eq "MD5") {
            $hasher = [System.Security.Cryptography.MD5]::Create()
        } else {
            return ""
        }

        $fileStream = [System.IO.File]::OpenRead($Path)
        $hashBytes = $hasher.ComputeHash($fileStream)
        return [System.BitConverter]::ToString($hashBytes).Replace("-", "")
    } catch {
        return ""
    } finally {
        if ($fileStream) { try { $fileStream.Close() } catch { } }
        # Clear() exists on every .NET version; Dispose() is not public before .NET 4
        if ($hasher) { try { $hasher.Clear() } catch { } }
    }
}

# Hash each binary once per run instead of once per connection
$HashCache = @{}
function Get-CachedFileHash {
    param([string]$Path, [string]$Algorithm)

    if (-not $Path) { return "" }
    $key = "$Algorithm|$Path"
    if (-not $HashCache.ContainsKey($key)) {
        $HashCache[$key] = Get-CompatibleFileHash -Path $Path -Algorithm $Algorithm
    }
    return $HashCache[$key]
}

function Get-CompatibleNetworkConnections {
    if ($HasNetCmdlets) {
        try {
            # Modern network cmdlets (PowerShell 3.0+ / Windows 8+, including Windows 10/11)
            $tcpConnections = Get-NetTCPConnection -ErrorAction SilentlyContinue |
                Select-Object @{Name='Protocol';Expression={'TCP'}},
                    LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess, CreationTime
            $udpConnections = Get-NetUDPEndpoint -ErrorAction SilentlyContinue |
                Select-Object @{Name='Protocol';Expression={'UDP'}},
                    LocalAddress, LocalPort,
                    @{Name='RemoteAddress';Expression={'0.0.0.0'}},
                    @{Name='RemotePort';Expression={0}},
                    @{Name='State';Expression={'N/A'}},
                    OwningProcess, CreationTime
            $modern = @($tcpConnections) + @($udpConnections) | Where-Object { $_ }
            if ($modern) { return $modern }
            Write-Warning "Network cmdlets returned no connections; falling back to netstat."
        } catch {
            Write-Warning "Network cmdlets failed, falling back to netstat: $($_.Exception.Message)"
        }
    }

    $connections = @()
    try {
        # Fallback to netstat parsing for older systems
        $netstatOutput = netstat -ano 2>$null
        $now = Get-Date
        foreach ($line in $netstatOutput) {
            # TCP    10.0.0.5:49712    52.1.2.3:443    ESTABLISHED    1234
            # UDP    0.0.0.0:123       *:*                            1234
            if ($line -match '^\s*(TCP|UDP)\s+(\S+):(\d+)\s+(\S+):(\d+|\*)\s+(?:(\S+)\s+)?(\d+)\s*$') {
                $remoteAddr = if ($matches[4] -eq '*') { '0.0.0.0' } else { $matches[4] }
                $remotePort = if ($matches[5] -eq '*') { 0 } else { [int]$matches[5] }
                $state      = if ($matches[6]) { $matches[6] } else { 'N/A' }

                $connections += New-Object PSObject -Property @{
                    Protocol      = $matches[1]
                    LocalAddress  = $matches[2]
                    LocalPort     = [int]$matches[3]
                    RemoteAddress = $remoteAddr
                    RemotePort    = $remotePort
                    State         = $state
                    OwningProcess = [int]$matches[7]   # not $pid: $PID is a read-only automatic variable
                    CreationTime  = $now
                }
            }
        }
    } catch {
        Write-Warning "netstat parsing failed: $($_.Exception.Message)"
    }

    return $connections
}

# Cache process and service data for performance
$AuditDate = ConvertTo-UnixTime (Get-Date)

$Processes = Get-CompatibleProcess | Group-Object Id -AsHashTable -AsString
if (-not $Processes) { $Processes = @{} }

$WP = @{}
Get-CompatibleWMIProcess | ForEach-Object { $WP["$($_.ProcessId)"] = $_ }

$Services = Get-CompatibleService | Group-Object ProcessId -AsHashTable -AsString
if (-not $Services) { $Services = @{} }

# Lookup helpers (all keyed by the process id as a string)
function Get-CachedProcess {
    param($ProcessId)
    $key = "$ProcessId"
    if ($Processes.ContainsKey($key)) { return @($Processes[$key])[0] }
    return $null
}

function Get-CachedWMIProcess {
    param($ProcessId)
    $key = "$ProcessId"
    if ($WP.ContainsKey($key)) { return $WP[$key] }
    return $null
}

function Get-CachedService {
    param($ProcessId)
    $key = "$ProcessId"
    if ($Services.ContainsKey($key)) { return @($Services[$key])[0] }
    return $null
}

function Get-ProcessNameById {
    param($ProcessId)
    $p = Get-CachedProcess $ProcessId
    if ($p) { return $p.Name }
    return ""
}

function Get-ProcessPathById {
    param($ProcessId)
    $p = Get-CachedProcess $ProcessId
    if ($p -and $p.Path) { return $p.Path }
    # Get-Process cannot read the path of some protected processes; WMI often can
    $w = Get-CachedWMIProcess $ProcessId
    if ($w -and $w.ExecutablePath) { return $w.ExecutablePath }
    return ""
}

function Get-ProcessCommandLineById {
    param($ProcessId)
    $w = Get-CachedWMIProcess $ProcessId
    if ($w -and $w.CommandLine) { return $w.CommandLine }
    return ""
}

function Get-ParentIdById {
    param($ProcessId)
    $w = Get-CachedWMIProcess $ProcessId
    if ($w) { return $w.ParentProcessId }
    return ""
}

$UserNameCache = @{}
function Get-ProcessUserName {
    param($ProcessId)

    $key = "$ProcessId"
    if ($UserNameCache.ContainsKey($key)) { return $UserNameCache[$key] }

    $name = "N/A"
    try {
        $p = Get-CachedProcess $ProcessId
        if ($p -and $p.UserName) {
            $name = $p.UserName
        } else {
            $owner = Invoke-ProcessMethod (Get-CachedWMIProcess $ProcessId) 'GetOwner'
            if ($owner -and $owner.User) {
                $name = if ($owner.Domain) { "$($owner.Domain)\$($owner.User)" } else { "$($owner.User)" }
            }
        }
    } catch { }

    $UserNameCache[$key] = $name
    return $name
}

$UserSidCache = @{}
function Get-ProcessUserSid {
    param($ProcessId)

    $key = "$ProcessId"
    if ($UserSidCache.ContainsKey($key)) { return $UserSidCache[$key] }

    $sid = "N/A"
    try {
        $result = Invoke-ProcessMethod (Get-CachedWMIProcess $ProcessId) 'GetOwnerSid'
        if ($result -and $result.Sid) { $sid = "$($result.Sid)" }
    } catch { }

    $UserSidCache[$key] = $sid
    return $sid
}

# ServiceDll lookup: svchost-hosted services name their real code in the registry value
# HKLM\SYSTEM\CurrentControlSet\Services\<name>\Parameters\ServiceDll (occasionally directly under the service key)
$ServiceDllCache = @{}
function Get-ServiceDllPath {
    param([string]$ServiceName)

    if (-not $ServiceName) { return "" }
    if ($ServiceDllCache.ContainsKey($ServiceName)) { return $ServiceDllCache[$ServiceName] }

    $dll = ""
    $serviceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
    foreach ($keyPath in @("$serviceKey\Parameters", $serviceKey)) {
        try {
            $item = Get-ItemProperty -LiteralPath $keyPath -Name ServiceDll -ErrorAction Stop
            if ($item -and $item.ServiceDll) {
                $dll = [System.Environment]::ExpandEnvironmentVariables("$($item.ServiceDll)")
                break
            }
        } catch { }
    }

    $ServiceDllCache[$ServiceName] = $dll
    return $dll
}

# All distinct ServiceDll paths for every service hosted in a process (a shared svchost can host several)
$ServiceDllsByPid = @{}
function Get-ServiceDllsById {
    param($ProcessId)

    $key = "$ProcessId"
    if ($key -eq '0' -or $key -eq '') { return @() }   # PID 0 groups every stopped service
    if ($ServiceDllsByPid.ContainsKey($key)) { return $ServiceDllsByPid[$key] }

    $paths = @()
    if ($Services.ContainsKey($key)) {
        foreach ($svc in @($Services[$key])) {
            $dll = Get-ServiceDllPath $svc.Name
            if ($dll -and ($paths -notcontains $dll)) { $paths += $dll }
        }
    }

    $ServiceDllsByPid[$key] = $paths
    return $paths
}

# Hashes in the same order as the paths, so position N in ServiceDLL matches position N in the hash columns
function Get-ServiceDllHashesById {
    param($ProcessId, [string]$Algorithm)

    $hashes = @()
    foreach ($dll in @(Get-ServiceDllsById $ProcessId)) {
        $hashes += (Get-CachedFileHash -Path $dll -Algorithm $Algorithm)
    }
    return ($hashes -join '; ')
}

function Get-ConnectionReport($connections) {
    $connections | Select-Object -Property LocalAddress, LocalPort, RemoteAddress, RemotePort, State,
        @{Name='Computername';Expression={$env:COMPUTERNAME}},
        @{Name='AuditDate';Expression={$AuditDate}},
        @{Name='Protocol';Expression={$_.Protocol}},
        @{Name='PID';Expression={$_.OwningProcess}},
        @{Name='Process';Expression={Get-ProcessNameById $_.OwningProcess}},
        @{Name='UserName';Expression={Get-ProcessUserName $_.OwningProcess}},
        @{Name='UserSID';Expression={Get-ProcessUserSid $_.OwningProcess}},
        @{Name='ParentPID';Expression={Get-ParentIdById $_.OwningProcess}},
        @{Name='ParentProcess';Expression={Get-ProcessNameById (Get-ParentIdById $_.OwningProcess)}},
        @{Name='ParentPath';Expression={Get-ProcessPathById (Get-ParentIdById $_.OwningProcess)}},
        @{Name='ParentSHA1';Expression={Get-CachedFileHash -Path (Get-ProcessPathById (Get-ParentIdById $_.OwningProcess)) -Algorithm 'SHA1'}},
        @{Name='ParentMD5';Expression={Get-CachedFileHash -Path (Get-ProcessPathById (Get-ParentIdById $_.OwningProcess)) -Algorithm 'MD5'}},
        @{Name='ParentCommandLine';Expression={Get-ProcessCommandLineById (Get-ParentIdById $_.OwningProcess)}},
        @{Name='ServiceName';Expression={$svc = Get-CachedService $_.OwningProcess; if ($svc) { $svc.Name } else { "" }}},
        @{Name='ServiceStartType';Expression={$svc = Get-CachedService $_.OwningProcess; if ($svc) { $svc.StartMode } else { "" }}},
        @{Name='ServiceDLL';Expression={@(Get-ServiceDllsById $_.OwningProcess) -join '; '}},
        @{Name='ServiceDLLSHA1';Expression={Get-ServiceDllHashesById $_.OwningProcess 'SHA1'}},
        @{Name='ServiceDLLMD5';Expression={Get-ServiceDllHashesById $_.OwningProcess 'MD5'}},
        @{Name='Path';Expression={Get-ProcessPathById $_.OwningProcess}},
        @{Name='ProcessSHA1';Expression={Get-CachedFileHash -Path (Get-ProcessPathById $_.OwningProcess) -Algorithm 'SHA1'}},
        @{Name='ProcessMD5';Expression={Get-CachedFileHash -Path (Get-ProcessPathById $_.OwningProcess) -Algorithm 'MD5'}},
        @{Name='CommandLine';Expression={Get-ProcessCommandLineById $_.OwningProcess}},
        @{Name='Connected';Expression={ConvertTo-UnixTime $_.CreationTime}}
}

# Get network connections using compatibility function
$allConnections = @(Get-CompatibleNetworkConnections)

# Generate the report
$combinedReport = Get-ConnectionReport $allConnections

# Export results with backwards compatibility
$filteredReport = @($combinedReport |
    Where-Object { $_.Process -ne 'Idle' -and $_.Process -ne '' } |
    Select-Object Computername, AuditDate, Protocol, UserName, UserSID, PID, ParentPID, ParentProcess, ParentPath, ParentSHA1, ParentMD5, ParentCommandLine, Process, ServiceName, Path,
        ServiceStartType, ServiceDLL, ServiceDLLSHA1, ServiceDLLMD5, ProcessSHA1, ProcessMD5, CommandLine, Connected, State, LocalAddress, LocalPort, RemoteAddress, RemotePort)

# Resolve the output folder so the final message shows exactly where the file went
try { $localpath = (Resolve-Path -LiteralPath $localpath -ErrorAction Stop).ProviderPath } catch { }
$csvPath = Join-Path $localpath "$env:COMPUTERNAME-activecomms.csv"

if ($filteredReport.Count -eq 0) {
    Write-Warning "No connections were collected ($($allConnections.Count) raw connections, $($Processes.Count) processes cached). Nothing written to $csvPath"
} else {
    $exported = $false
    try {
        if ($PSVersion -ge 3) {
            $filteredReport | Export-Csv -Path $csvPath -Append -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
        } else {
            # PowerShell 2.0 doesn't support -Append or -Encoding UTF8
            if (Test-Path $csvPath) {
                $existingData = @(Import-Csv $csvPath -ErrorAction SilentlyContinue)
                $combinedData = $existingData + $filteredReport
                $combinedData | Export-Csv -Path $csvPath -NoTypeInformation -ErrorAction Stop
            } else {
                $filteredReport | Export-Csv -Path $csvPath -NoTypeInformation -ErrorAction Stop
            }
        }
        $exported = $true
    } catch {
        Write-Warning "Failed to export CSV: $($_.Exception.Message)"
        # Fallback: write to a new file without advanced parameters
        # (covers -Append failing because an older CSV has different columns)
        try {
            $csvPath = Join-Path $localpath ("$env:COMPUTERNAME-activecomms-{0}.csv" -f $AuditDate)
            $filteredReport | Export-Csv -Path $csvPath -NoTypeInformation -ErrorAction Stop
            $exported = $true
        } catch {
            Write-Error "Critical error: Unable to export results to CSV file. $($_.Exception.Message)"
        }
    }

    if ($exported) {
        Write-Host "Wrote $($filteredReport.Count) rows to $csvPath"
    }
}
