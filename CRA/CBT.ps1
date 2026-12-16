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
$localpath = '.' #update path to a preferred output location (removable media or a share keeps the CSV off the suspect machine)
$outputFile = "$env:COMPUTERNAME-activecomms.csv" #output file name: <COMPUTERNAME>-activecomms.csv

# Footprint controls
$ResolveProtectedPaths = $true   # in-memory kernel32 lookup of lsass/services/wininit paths; no compiler, no files on disk
$CheckSignatures       = $true   # Authenticode columns; Windows crypto services do the verification and may update their own caches; set $false to skip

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
$HasAuthenticode = $CheckSignatures -and (Test-CommandAvailable 'Get-AuthenticodeSignature')

# Native image-path lookup for protected processes (lsass, services, wininit, ...).
# Get-Process and WMI cannot read their paths, but QueryFullProcessImageName only needs
# PROCESS_QUERY_LIMITED_INFORMATION (Windows Vista and later).
# The three kernel32 calls are declared in a dynamic assembly that exists only in this process's memory:
# no compiler is launched and nothing is written to disk (Add-Type would do both).
$NativeKernel32 = $null
$HasNativePath = $false
if ($ResolveProtectedPaths -and $WinVersion.Major -ge 6) {
    try {
        $asmName = New-Object System.Reflection.AssemblyName('CbtNativeInMemory')
        $runOnly = [System.Reflection.Emit.AssemblyBuilderAccess]::Run
        $defineStatic = [System.Reflection.Emit.AssemblyBuilder].GetMethod('DefineDynamicAssembly',
            [Type[]]@([System.Reflection.AssemblyName], [System.Reflection.Emit.AssemblyBuilderAccess]))
        if ($defineStatic) {
            $asmBuilder = [System.Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly($asmName, $runOnly)   # .NET 4.5+ / .NET Core
        } else {
            $asmBuilder = [System.AppDomain]::CurrentDomain.DefineDynamicAssembly($asmName, $runOnly)           # .NET 2.0 - 4.0
        }
        $moduleBuilder = $asmBuilder.DefineDynamicModule('CbtNativeInMemory')
        $typeBuilder   = $moduleBuilder.DefineType('CbtNativeInMemory.Kernel32',
            [System.Reflection.TypeAttributes]'Public, Class')

        $methodAttrs = [System.Reflection.MethodAttributes]'Public, Static, PinvokeImpl, HideBySig'
        $managedConv = [System.Reflection.CallingConventions]::Standard
        $nativeConv  = [System.Runtime.InteropServices.CallingConvention]::Winapi
        $unicode     = [System.Runtime.InteropServices.CharSet]::Unicode
        $preserveSig = [System.Reflection.MethodImplAttributes]::PreserveSig

        $signatures = @(
            @{ Name = 'OpenProcess'; Entry = 'OpenProcess'; Returns = [IntPtr];
               Params = [Type[]]@([UInt32], [Boolean], [UInt32]) },
            @{ Name = 'QueryFullProcessImageName'; Entry = 'QueryFullProcessImageNameW'; Returns = [Boolean];
               Params = [Type[]]@([IntPtr], [UInt32], [System.Text.StringBuilder], [UInt32].MakeByRefType()) },
            @{ Name = 'CloseHandle'; Entry = 'CloseHandle'; Returns = [Boolean];
               Params = [Type[]]@([IntPtr]) }
        )
        foreach ($sig in $signatures) {
            $method = $typeBuilder.DefinePInvokeMethod($sig.Name, 'kernel32.dll', $sig.Entry, $methodAttrs,
                $managedConv, $sig.Returns, $sig.Params, $nativeConv, $unicode)
            $method.SetImplementationFlags(($method.GetMethodImplementationFlags() -bor $preserveSig))
        }

        $NativeKernel32 = $typeBuilder.CreateType()
        $HasNativePath = $true
    } catch {
        Write-Warning "Native path lookup unavailable; protected processes will have blank paths: $($_.Exception.Message)"
    }
}

function Get-NativeImagePath {
    param($ProcessId)

    if (-not $HasNativePath) { return "" }
    $handle = [IntPtr]::Zero
    try {
        $handle = $NativeKernel32::OpenProcess([uint32]0x1000, $false, [uint32]$ProcessId)   # PROCESS_QUERY_LIMITED_INFORMATION
        if ($handle -eq [IntPtr]::Zero) { return "" }
        $buffer = New-Object System.Text.StringBuilder 32768
        [uint32]$size = $buffer.Capacity
        if ($NativeKernel32::QueryFullProcessImageName($handle, [uint32]0, $buffer, [ref]$size)) {
            return $buffer.ToString(0, [int]$size)
        }
        return ""
    } catch {
        return ""
    } finally {
        if ($handle -ne [IntPtr]::Zero) { try { [void]$NativeKernel32::CloseHandle($handle) } catch { } }
    }
}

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

# Every service hosted in a process, sorted by name so all the Service* columns list them in the same order
function Get-ServicesById {
    param($ProcessId)
    $key = "$ProcessId"
    if ($key -eq '0' -or $key -eq '') { return @() }   # PID 0 groups every stopped service
    if ($Services.ContainsKey($key)) { return @($Services[$key] | Sort-Object Name) }
    return @()
}

# Joins one value per service with "; ", keeping blanks so positions line up across columns.
# Returns an empty string when every value is blank.
function Join-Aligned {
    param($Values)
    $list = @($Values)
    if (-not ($list | Where-Object { $_ })) { return "" }
    return ($list -join '; ')
}

function Get-ServiceNamesById {
    param($ProcessId)
    $names = @()
    foreach ($svc in @(Get-ServicesById $ProcessId)) { $names += "$($svc.Name)" }
    return (Join-Aligned $names)
}

function Get-ServiceStartTypesById {
    param($ProcessId)
    $modes = @()
    foreach ($svc in @(Get-ServicesById $ProcessId)) { $modes += "$($svc.StartMode)" }
    return (Join-Aligned $modes)
}

function Get-ProcessNameById {
    param($ProcessId)
    $p = Get-CachedProcess $ProcessId
    if ($p) { return $p.Name }
    return ""
}

$PathCache = @{}
function Get-ProcessPathById {
    param($ProcessId)

    $key = "$ProcessId"
    if ($key -eq '') { return "" }
    if ($PathCache.ContainsKey($key)) { return $PathCache[$key] }

    $path = ""
    $p = Get-CachedProcess $ProcessId
    if ($p -and $p.Path) {
        $path = "$($p.Path)"
    } else {
        # Get-Process cannot read the path of some protected processes; WMI sometimes can
        $w = Get-CachedWMIProcess $ProcessId
        if ($w -and $w.ExecutablePath) { $path = "$($w.ExecutablePath)" }
    }

    # Last resort for protected processes. Only used for PIDs that were running when the caches were built.
    if (-not $path -and $HasNativePath -and ($p -or (Get-CachedWMIProcess $ProcessId))) {
        try {
            $native = Get-NativeImagePath $ProcessId
            if ($native -and [System.IO.Path]::IsPathRooted($native)) { $path = $native }
        } catch { }
    }

    $PathCache[$key] = $path
    return $path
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

function Get-ProcessStartById {
    param($ProcessId)
    try {
        $w = Get-CachedWMIProcess $ProcessId
        if (-not $w) { return $null }
        $created = $w.CreationDate
        if ($created -is [datetime]) { return $created }                 # CIM instance
        if ($created) { return [System.Management.ManagementDateTimeConverter]::ToDateTime("$created") }   # WMI string
    } catch { }
    return $null
}

# Windows keeps a process's recorded parent PID after the parent exits, and the PID can be reused.
# A parent is only genuine if it is still running and started no later than the child.
#   Running    - parent is running and started before the child
#   Exited     - no running process has the recorded parent PID
#   PIDReused  - the PID now belongs to a process that started after the child (not the real parent)
#   Unverified - parent is running but a start time was unavailable for the comparison
$ParentStatusCache = @{}
function Get-ParentStatusById {
    param($ProcessId)

    $key = "$ProcessId"
    if ($ParentStatusCache.ContainsKey($key)) { return $ParentStatusCache[$key] }

    $status = ""
    $w = Get-CachedWMIProcess $ProcessId
    if ($w) {
        $ppid = $w.ParentProcessId
        if (-not (Get-CachedWMIProcess $ppid)) {
            $status = "Exited"
        } else {
            $childStart  = Get-ProcessStartById $ProcessId
            $parentStart = Get-ProcessStartById $ppid
            if (-not $childStart -or -not $parentStart) {
                $status = "Unverified"
            } elseif ($parentStart -le $childStart) {
                $status = "Running"
            } else {
                $status = "PIDReused"
            }
        }
    }

    $ParentStatusCache[$key] = $status
    return $status
}

# Parent PID to use for the Parent* detail columns: blank when the recorded PID is not the real parent
function Get-ValidParentIdById {
    param($ProcessId)
    $status = Get-ParentStatusById $ProcessId
    if ($status -eq 'Running' -or $status -eq 'Unverified') { return (Get-ParentIdById $ProcessId) }
    return ""
}

# Authenticode status and signer, cached per file
$SignatureCache = @{}
function Get-CachedSignature {
    param([string]$Path)

    $empty = @{ Status = ""; Signer = "" }
    if (-not $Path -or -not $HasAuthenticode) { return $empty }
    if ($SignatureCache.ContainsKey($Path)) { return $SignatureCache[$Path] }

    $result = @{ Status = ""; Signer = "" }
    try {
        if (Test-Path -LiteralPath $Path) {
            $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
            if ($sig) {
                $result.Status = "$($sig.Status)"
                if ($sig.SignerCertificate) {
                    $subject = "$($sig.SignerCertificate.Subject)"
                    if ($subject -match 'CN="([^"]+)"') {
                        $result.Signer = $matches[1]
                    } elseif ($subject -match 'CN=([^,]+)') {
                        $result.Signer = $matches[1].Trim()
                    } else {
                        $result.Signer = $subject
                    }
                }
            }
        }
    } catch {
        $result.Status = "Error"
    }

    $SignatureCache[$Path] = $result
    return $result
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

# One ServiceDll entry per hosted service, in the same order as ServiceName (blank where a service has none)
$ServiceDllsByPid = @{}
function Get-ServiceDllsById {
    param($ProcessId)

    $key = "$ProcessId"
    if ($key -eq '0' -or $key -eq '') { return @() }   # PID 0 groups every stopped service
    if ($ServiceDllsByPid.ContainsKey($key)) { return $ServiceDllsByPid[$key] }

    $paths = @()
    foreach ($svc in @(Get-ServicesById $ProcessId)) {
        $paths += "$(Get-ServiceDllPath $svc.Name)"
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
    return (Join-Aligned $hashes)
}

function Get-ServiceDllSignaturesById {
    param($ProcessId)

    $statuses = @()
    foreach ($dll in @(Get-ServiceDllsById $ProcessId)) {
        $statuses += "$((Get-CachedSignature $dll).Status)"
    }
    return (Join-Aligned $statuses)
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
        @{Name='ParentStatus';Expression={Get-ParentStatusById $_.OwningProcess}},
        @{Name='ParentProcess';Expression={Get-ProcessNameById (Get-ValidParentIdById $_.OwningProcess)}},
        @{Name='ParentPath';Expression={Get-ProcessPathById (Get-ValidParentIdById $_.OwningProcess)}},
        @{Name='ParentSHA1';Expression={Get-CachedFileHash -Path (Get-ProcessPathById (Get-ValidParentIdById $_.OwningProcess)) -Algorithm 'SHA1'}},
        @{Name='ParentMD5';Expression={Get-CachedFileHash -Path (Get-ProcessPathById (Get-ValidParentIdById $_.OwningProcess)) -Algorithm 'MD5'}},
        @{Name='ParentCommandLine';Expression={Get-ProcessCommandLineById (Get-ValidParentIdById $_.OwningProcess)}},
        @{Name='ServiceName';Expression={Get-ServiceNamesById $_.OwningProcess}},
        @{Name='ServiceStartType';Expression={Get-ServiceStartTypesById $_.OwningProcess}},
        @{Name='ServiceDLL';Expression={Join-Aligned @(Get-ServiceDllsById $_.OwningProcess)}},
        @{Name='ServiceDLLSHA1';Expression={Get-ServiceDllHashesById $_.OwningProcess 'SHA1'}},
        @{Name='ServiceDLLMD5';Expression={Get-ServiceDllHashesById $_.OwningProcess 'MD5'}},
        @{Name='ServiceDLLSignature';Expression={Get-ServiceDllSignaturesById $_.OwningProcess}},
        @{Name='Path';Expression={Get-ProcessPathById $_.OwningProcess}},
        @{Name='ProcessSHA1';Expression={Get-CachedFileHash -Path (Get-ProcessPathById $_.OwningProcess) -Algorithm 'SHA1'}},
        @{Name='ProcessMD5';Expression={Get-CachedFileHash -Path (Get-ProcessPathById $_.OwningProcess) -Algorithm 'MD5'}},
        @{Name='ProcessSignature';Expression={(Get-CachedSignature (Get-ProcessPathById $_.OwningProcess)).Status}},
        @{Name='ProcessSigner';Expression={(Get-CachedSignature (Get-ProcessPathById $_.OwningProcess)).Signer}},
        @{Name='CommandLine';Expression={Get-ProcessCommandLineById $_.OwningProcess}},
        @{Name='Connected';Expression={ConvertTo-UnixTime $_.CreationTime}}
}

# Get network connections using compatibility function
$allConnections = @(Get-CompatibleNetworkConnections)

# Generate the report
$combinedReport = @(Get-ConnectionReport $allConnections)

# Every outbound TCP connection is reported twice: a Bound row (local port reserved, no remote) and
# the Established row that uses it. Drop a Bound row only when the same PID and local port also
# appears in another state; an unpaired Bound row (port held but not in use) is kept.
$liveTcp = @{}
$combinedReport | Where-Object { $_.Protocol -eq 'TCP' -and $_.State -ne 'Bound' } |
    ForEach-Object { $liveTcp["$($_.PID)|$($_.LocalPort)"] = $true }
$combinedReport = @($combinedReport | Where-Object {
    $_.Protocol -ne 'TCP' -or $_.State -ne 'Bound' -or -not $liveTcp.ContainsKey("$($_.PID)|$($_.LocalPort)")
})

# Export results with backwards compatibility
$filteredReport = @($combinedReport |
    Where-Object { $_.Process -ne 'Idle' -and $_.Process -ne '' } |
    Select-Object Computername, AuditDate, Protocol, UserName, UserSID, PID, ParentPID, ParentStatus, ParentProcess, ParentPath, ParentSHA1, ParentMD5, ParentCommandLine, Process, ServiceName, Path,
        ServiceStartType, ServiceDLL, ServiceDLLSHA1, ServiceDLLMD5, ServiceDLLSignature, ProcessSHA1, ProcessMD5, ProcessSignature, ProcessSigner, CommandLine, Connected, State, LocalAddress, LocalPort, RemoteAddress, RemotePort)

# Resolve the output folder so the final message shows exactly where the file went
try { $localpath = (Resolve-Path -LiteralPath $localpath -ErrorAction Stop).ProviderPath } catch { }
$csvPath = Join-Path $localpath $outputFile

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
            $fallbackFile = [System.IO.Path]::GetFileNameWithoutExtension($outputFile) + "-$AuditDate" + [System.IO.Path]::GetExtension($outputFile)
            $csvPath = Join-Path $localpath $fallbackFile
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
