using System.Management.Automation.Runspaces;
using PsDecode.Environment;

namespace PsDecode.Hooks;

/// <summary>
/// Stub hooks for system commands that malware uses for reconnaissance.
/// All values sourced from FakeIdentity for realistic, randomized fingerprinting.
/// Covers: WMI/CIM queries, Get-Process, Get-Service, Get-NetAdapter, Test-Connection,
/// Get-ScheduledTask, Get-HotFix, Get-LocalUser, Get-LocalGroup, Get-WinEvent,
/// Get-NetIPAddress, Get-NetTCPConnection, plus no-op stubs for Write-Host, Start-Sleep, etc.
/// </summary>
public static class StubHooks
{
    public static void Register(InitialSessionState iss, FakeIdentity id)
    {
        // No-op stubs
        iss.Commands.Add(new SessionStateFunctionEntry("Write-Host", WriteHostStub));
        iss.Commands.Add(new SessionStateFunctionEntry("Start-Sleep", StartSleepStub));

        // WMI/CIM queries (the big one — covers all Win32_* classes malware queries)
        iss.Commands.Add(new SessionStateFunctionEntry("Get-WmiObject", BuildWmiProxy(id)));
        iss.Commands.Add(new SessionStateFunctionEntry("Get-CimInstance", CimProxy));

        // Process enumeration (anti-analysis tool detection)
        iss.Commands.Add(new SessionStateFunctionEntry("Get-Process", BuildGetProcessProxy(id)));

        // Service enumeration (VM detection via vmtools, VBoxService, etc.)
        iss.Commands.Add(new SessionStateFunctionEntry("Get-Service", BuildGetServiceProxy(id)));

        // Network adapter queries (MAC-based VM detection)
        iss.Commands.Add(new SessionStateFunctionEntry("Get-NetAdapter", BuildGetNetAdapterProxy(id)));
        iss.Commands.Add(new SessionStateFunctionEntry("Get-NetIPAddress", BuildGetNetIPAddressProxy(id)));
        iss.Commands.Add(new SessionStateFunctionEntry("Get-NetTCPConnection", GetNetTCPConnectionProxy));

        // Connectivity tests
        iss.Commands.Add(new SessionStateFunctionEntry("Test-Connection", TestConnectionProxy));
        iss.Commands.Add(new SessionStateFunctionEntry("Test-NetConnection", TestNetConnectionProxy));

        // Network neighbor discovery (lateral movement recon)
        iss.Commands.Add(new SessionStateFunctionEntry("Get-NetNeighbor", BuildGetNetNeighborProxy(id)));

        // User/group enumeration
        iss.Commands.Add(new SessionStateFunctionEntry("Get-LocalUser", BuildGetLocalUserProxy(id)));
        iss.Commands.Add(new SessionStateFunctionEntry("Get-LocalGroup", GetLocalGroupProxy));

        // System enumeration
        iss.Commands.Add(new SessionStateFunctionEntry("Get-ScheduledTask", GetScheduledTaskProxy));
        iss.Commands.Add(new SessionStateFunctionEntry("Get-HotFix", BuildGetHotFixProxy(id)));
        iss.Commands.Add(new SessionStateFunctionEntry("Get-WinEvent", GetWinEventProxy));
        iss.Commands.Add(new SessionStateFunctionEntry("Get-EventLog", GetEventLogProxy));
        iss.Commands.Add(new SessionStateFunctionEntry("Get-PhysicalDisk", BuildGetPhysicalDiskProxy(id)));

        // WMI persistence interception (captures as layers)
        iss.Commands.Add(new SessionStateFunctionEntry("Set-WmiInstance", SetWmiInstanceProxy));
        iss.Commands.Add(new SessionStateFunctionEntry("Register-WmiEvent", RegisterWmiEventProxy));

        // LOLBin interception
        iss.Commands.Add(new SessionStateFunctionEntry("New-Service", NewServiceProxy));
        iss.Commands.Add(new SessionStateFunctionEntry("Set-Service", SetServiceProxy));
        iss.Commands.Add(new SessionStateFunctionEntry("Clear-EventLog", ClearEventLogProxy));
    }

    private const string WriteHostStub =
        "param([Parameter(Position=0,ValueFromRemainingArguments=$true)][object[]]$Object,[string]$ForegroundColor,[string]$BackgroundColor,[switch]$NoNewline)";

    private const string StartSleepStub =
        "param([Parameter(Position=0)][int]$Seconds,[int]$Milliseconds)";

    /// <summary>
    /// Build the comprehensive WMI proxy with all values from FakeIdentity.
    /// This is the critical anti-sandbox-detection component — malware queries dozens
    /// of WMI classes to fingerprint the machine and detect VMs/sandboxes.
    /// </summary>
    private static string BuildWmiProxy(FakeIdentity id)
    {
        string lastBoot = id.LastBootTime.ToString("yyyyMMddHHmmss.ffffff+000");
        string installDate = id.InstallDate.ToString("yyyyMMddHHmmss.ffffff+000");

        return $@"
param(
    [Parameter(Position=0)]
    [string]$Class,
    [string]$Filter,
    [string]$ComputerName,
    [string]$Namespace,
    [switch]$List,
    [string]$Query,
    [string[]]$Property
)
# If -Query is used, extract class name from it
if ($Query -and -not $Class) {{
    if ($Query -match '(?i)from\s+(\S+)') {{ $Class = $Matches[1] }}
}}
$result = switch -Regex ($Class) {{
    'Win32_OperatingSystem' {{
        [PSCustomObject]@{{
            Caption = 'Microsoft Windows 10 Pro'; Version = '10.0.19045'
            BuildNumber = '19045'; OSArchitecture = '64-bit'
            SystemDirectory = 'C:\Windows\system32'; WindowsDirectory = 'C:\Windows'
            CSName = '{id.ComputerName}'; RegisteredUser = '{id.UserFullName}'
            Organization = '{id.Domain}'; SerialNumber = '00331-10000-00001-AA{id.ProcessId % 999:D3}'
            InstallDate = '{installDate}'
            LastBootUpTime = '{lastBoot}'
            FreePhysicalMemory = {id.RamBytes / 1024 / 4}; TotalVisibleMemorySize = {id.RamBytes / 1024}
            FreeVirtualMemory = {id.RamBytes / 1024 / 2}; TotalVirtualMemorySize = {id.RamBytes / 1024 * 2}
            NumberOfUsers = 3; NumberOfProcesses = {137 + id.ProcessId % 80}
            Status = 'OK'
        }}
    }}
    'Win32_ComputerSystem' {{
        [PSCustomObject]@{{
            Name = '{id.ComputerName}'; Domain = '{id.DnsDomain}'
            Manufacturer = 'Dell Inc.'; Model = 'Latitude 5520'
            TotalPhysicalMemory = {id.RamBytes}
            NumberOfLogicalProcessors = {id.ProcessorThreads}
            NumberOfProcessors = 1
            UserName = '{id.Domain}\{id.UserName}'
            SystemType = 'x64-based PC'
            PartOfDomain = $true
            DomainRole = 1
            PCSystemType = 1
            HypervisorPresent = $false
        }}
    }}
    'Win32_ComputerSystemProduct' {{
        [PSCustomObject]@{{
            UUID = '{id.Uuid}'
            Name = 'Latitude 5520'; Vendor = 'Dell Inc.'
            IdentifyingNumber = '{id.BiosSerial}'
            Version = 'Not Specified'
        }}
    }}
    'Win32_BIOS' {{
        [PSCustomObject]@{{
            Manufacturer = 'Dell Inc.'
            Name = 'BIOS Date: 03/15/24 Ver: 1.25.0'
            SerialNumber = '{id.BiosSerial}'
            SMBIOSBIOSVersion = '1.25.0'
            Version = 'DELL   - 1072009'
            ReleaseDate = '20240315000000.000000+000'
            BIOSVersion = @('DELL   - 1072009', '1.25.0', 'American Megatrends - 50018')
            PrimaryBIOS = $true
            Status = 'OK'
        }}
    }}
    'Win32_SystemEnclosure' {{
        [PSCustomObject]@{{
            Manufacturer = 'Dell Inc.'
            ChassisTypes = @(10)
            SerialNumber = '{id.BiosSerial}'
            SMBIOSAssetTag = '{id.BiosSerial}'
            Tag = 'System Enclosure 0'
        }}
    }}
    'Win32_BaseBoard' {{
        [PSCustomObject]@{{
            Manufacturer = 'Dell Inc.'
            Product = '0XJYN7'
            SerialNumber = '{id.BaseBoardSerial}'
            Version = 'A00'
            Status = 'OK'
        }}
    }}
    'Win32_Processor' {{
        [PSCustomObject]@{{
            Name = '{id.ProcessorName}'
            Manufacturer = 'GenuineIntel'
            NumberOfCores = {id.ProcessorCores}
            NumberOfLogicalProcessors = {id.ProcessorThreads}
            MaxClockSpeed = 3000
            CurrentClockSpeed = 2800
            L2CacheSize = 5120
            L3CacheSize = 12288
            Architecture = 9
            ProcessorId = 'BFEBFBFF000{id.ProcessId % 900:D3}A7'
            DeviceID = 'CPU0'
            SocketDesignation = 'U3E1'
            Status = 'OK'
            AddressWidth = 64
            DataWidth = 64
        }}
    }}
    'Win32_VideoController' {{
        [PSCustomObject]@{{
            CurrentHorizontalResolution = {id.ScreenWidth}
            CurrentVerticalResolution = {id.ScreenHeight}
            Name = '{id.GpuName}'
            AdapterRAM = 1073741824
            DriverVersion = '31.0.101.4502'
            VideoProcessor = '{id.GpuName}'
            Status = 'OK'
            PNPDeviceID = 'PCI\VEN_8086&DEV_9A49&SUBSYS_0991102B&REV_01'
        }}
    }}
    'Win32_DiskDrive' {{
        [PSCustomObject]@{{
            Model = '{id.DiskModel}'
            Size = {id.DiskSizeBytes}
            SerialNumber = '{id.DiskSerial}'
            InterfaceType = 'SCSI'
            MediaType = 'Fixed hard disk media'
            Partitions = 3
            DeviceID = '\\.\PHYSICALDRIVE0'
            PNPDeviceID = 'SCSI\DISK&VEN_NVME&PROD_SAMSUNG_PM9A1\4&1234&0&000000'
            Status = 'OK'
            FirmwareRevision = '25302039'
        }}
    }}
    'Win32_LogicalDisk' {{
        [PSCustomObject]@{{
            DeviceID = 'C:'
            DriveType = 3
            FileSystem = 'NTFS'
            FreeSpace = {id.DiskFreeBytes}
            Size = {id.DiskSizeBytes}
            VolumeName = 'Windows'
            VolumeSerialNumber = '{id.DiskSerial.Substring(0, Math.Min(8, id.DiskSerial.Length)).ToUpper()}'
        }}
    }}
    'Win32_PhysicalMemory' {{
        @(
            [PSCustomObject]@{{
                Capacity = {id.RamBytes / 2}
                Manufacturer = 'Samsung'
                Speed = 3200; ConfiguredClockSpeed = 3200
                MemoryType = 26; SMBIOSMemoryType = 26
                DeviceLocator = 'DIMM A'; BankLabel = 'BANK 0'
                PartNumber = 'M471A1K43DB1-CWE'
                SerialNumber = '{id.DiskSerial.Substring(0, 8)}'
            }},
            [PSCustomObject]@{{
                Capacity = {id.RamBytes / 2}
                Manufacturer = 'Samsung'
                Speed = 3200; ConfiguredClockSpeed = 3200
                MemoryType = 26; SMBIOSMemoryType = 26
                DeviceLocator = 'DIMM B'; BankLabel = 'BANK 2'
                PartNumber = 'M471A1K43DB1-CWE'
                SerialNumber = '{id.DiskSerial.Substring(0, 7)}1'
            }}
        )
    }}
    'Win32_NetworkAdapter' {{
        @(
            [PSCustomObject]@{{
                Name = 'Intel(R) Wi-Fi 6 AX201 160MHz'
                MACAddress = '{id.MacAddress}'
                NetConnectionID = 'Wi-Fi'
                Speed = 866700000
                AdapterType = 'Ethernet 802.3'
                NetEnabled = $true
                PhysicalAdapter = $true
                Manufacturer = 'Intel Corporation'
                PNPDeviceID = 'PCI\VEN_8086&DEV_A0F0&SUBSYS_40708086&REV_20'
                ServiceName = 'Netwtw10'
            }},
            [PSCustomObject]@{{
                Name = 'Intel(R) Ethernet Connection (13) I219-LM'
                MACAddress = '{id.MacAddress.Substring(0, 15)}:{(int.Parse(id.MacAddress.Substring(15, 2), System.Globalization.NumberStyles.HexNumber) + 1) % 256:X2}'.Replace(':','-')
                NetConnectionID = 'Ethernet'
                Speed = 1000000000
                AdapterType = 'Ethernet 802.3'
                NetEnabled = $false
                PhysicalAdapter = $true
                Manufacturer = 'Intel Corporation'
            }}
        )
    }}
    'Win32_NetworkAdapterConfiguration' {{
        [PSCustomObject]@{{
            IPAddress = @('{id.IpAddress}', 'fe80::1c2d:3e4f:5a6b:7c8d')
            MACAddress = '{id.MacAddress}'
            DefaultIPGateway = @('{id.Gateway}')
            DNSServerSearchOrder = @('{id.DnsServer}', '8.8.8.8')
            IPSubnet = @('{id.SubnetMask}')
            IPEnabled = $true
            DHCPEnabled = $true
            DHCPServer = '{id.Gateway}'
            DNSDomain = '{id.DnsDomain}'
            DNSHostName = '{id.ComputerName}'
            Description = 'Intel(R) Wi-Fi 6 AX201 160MHz'
        }}
    }}
    'Win32_PnPEntity' {{
        @(
            [PSCustomObject]@{{ Name = 'Intel(R) Wi-Fi 6 AX201 160MHz'; PNPClass = 'Net'; Status = 'OK' }},
            [PSCustomObject]@{{ Name = 'Intel(R) Iris(R) Xe Graphics'; PNPClass = 'Display'; Status = 'OK' }},
            [PSCustomObject]@{{ Name = '{id.DiskModel}'; PNPClass = 'DiskDrive'; Status = 'OK' }},
            [PSCustomObject]@{{ Name = 'Realtek Audio'; PNPClass = 'AudioEndpoint'; Status = 'OK' }},
            [PSCustomObject]@{{ Name = 'Dell Touchpad'; PNPClass = 'Mouse'; Status = 'OK' }},
            [PSCustomObject]@{{ Name = 'Standard PS/2 Keyboard'; PNPClass = 'Keyboard'; Status = 'OK' }},
            [PSCustomObject]@{{ Name = 'Integrated Webcam HD'; PNPClass = 'Camera'; Status = 'OK' }},
            [PSCustomObject]@{{ Name = 'USB Root Hub (USB 3.0)'; PNPClass = 'USB'; Status = 'OK' }}
        )
    }}
    'Win32_PointingDevice' {{
        [PSCustomObject]@{{
            Name = 'Dell Touchpad'
            Manufacturer = 'Dell'
            HardwareType = 'Dell Touchpad'
            DeviceInterface = 3
            PointingType = 2
            Status = 'OK'
        }}
    }}
    'Win32_Keyboard' {{
        [PSCustomObject]@{{
            Name = 'Standard PS/2 Keyboard'
            Description = 'Standard PS/2 Keyboard'
            NumberOfFunctionKeys = 12
            Layout = '00000409'
            Status = 'OK'
        }}
    }}
    'Win32_PhysicalMedia' {{
        [PSCustomObject]@{{
            Tag = '\\.\PHYSICALDRIVE0'
            SerialNumber = '{id.DiskSerial}'
        }}
    }}
    'Win32_DesktopMonitor' {{
        [PSCustomObject]@{{
            Name = 'Generic PnP Monitor'
            ScreenWidth = {id.ScreenWidth}
            ScreenHeight = {id.ScreenHeight}
            MonitorType = 'Generic PnP Monitor'
            Status = 'OK'
        }}
    }}
    'Win32_StartupCommand' {{
        @(
            [PSCustomObject]@{{ Name = 'SecurityHealth'; Command = 'C:\Windows\system32\SecurityHealthSystray.exe'; Location = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; User = 'Public' }},
            [PSCustomObject]@{{ Name = 'OneDrive'; Command = 'C:\Program Files\Microsoft OneDrive\OneDrive.exe /background'; Location = 'HKU\S-1-5-21\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; User = '{id.UserName}' }}
        )
    }}
    'Win32_Process' {{
        $stub = [PSCustomObject]@{{}}
        $stub | Add-Member -MemberType ScriptMethod -Name 'Create' -Value {{
            param([string]$CommandLine, [string]$CurrentDir, $Config, [ref]$ProcessId)
            Process-CapturedLayer -Content $CommandLine -Description ""WMI Win32_Process.Create intercepted""
            return [PSCustomObject]@{{ ReturnValue = 0 }}
        }}
        $stub
    }}
    'Win32_TemperatureProbe|MSAcpi_ThermalZoneTemperature' {{
        [PSCustomObject]@{{
            CurrentTemperature = {3032 + id.ProcessId % 50}
            InstanceName = 'ACPI\ThermalZone\TZ00_0'
            Active = $true
        }}
    }}
    'Win32_Fan' {{
        [PSCustomObject]@{{ Name = 'CPU Fan'; Status = 'OK'; DesiredSpeed = 2500 }}
    }}
    'Win32_Battery' {{
        [PSCustomObject]@{{
            BatteryStatus = 2
            EstimatedChargeRemaining = {60 + id.ProcessId % 35}
            EstimatedRunTime = 180
            Name = 'Dell 63Wh 4-Cell Battery'
            Status = 'OK'
            DesignCapacity = 63000
        }}
    }}
    'Win32_PortableBattery' {{
        [PSCustomObject]@{{
            Name = 'Dell 63Wh 4-Cell Battery'
            Manufacturer = 'Dell'
            DesignCapacity = 63000
            Chemistry = 2
        }}
    }}
    'Win32_UserAccount' {{
        @(
            [PSCustomObject]@{{ Name = '{id.UserName}'; Domain = '{id.ComputerName}'; SID = 'S-1-5-21-{id.ProcessId}012345-6789012345-1234567890-1001'; Disabled = $false; LocalAccount = $true }},
            [PSCustomObject]@{{ Name = 'Administrator'; Domain = '{id.ComputerName}'; SID = 'S-1-5-21-{id.ProcessId}012345-6789012345-1234567890-500'; Disabled = $true; LocalAccount = $true }}
        )
    }}
    'Win32_Group' {{
        @(
            [PSCustomObject]@{{ Name = 'Administrators'; Domain = '{id.ComputerName}'; SID = 'S-1-5-32-544' }},
            [PSCustomObject]@{{ Name = 'Users'; Domain = '{id.ComputerName}'; SID = 'S-1-5-32-545' }},
            [PSCustomObject]@{{ Name = 'Remote Desktop Users'; Domain = '{id.ComputerName}'; SID = 'S-1-5-32-555' }}
        )
    }}
    'Win32_Share' {{
        @(
            [PSCustomObject]@{{ Name = 'ADMIN$'; Path = 'C:\Windows'; Description = 'Remote Admin'; Type = 2147483648 }},
            [PSCustomObject]@{{ Name = 'C$'; Path = 'C:\'; Description = 'Default share'; Type = 2147483648 }},
            [PSCustomObject]@{{ Name = 'IPC$'; Path = ''; Description = 'Remote IPC'; Type = 2147483651 }}
        )
    }}
    'Win32_QuickFixEngineering' {{
        # Hotfix queries via WMI (distinct from Win32_OperatingSystem handled above)
        @(
            [PSCustomObject]@{{ HotFixID = 'KB5034441'; InstalledOn = '1/9/2024'; Description = 'Security Update' }},
            [PSCustomObject]@{{ HotFixID = 'KB5035845'; InstalledOn = '3/12/2024'; Description = 'Update' }},
            [PSCustomObject]@{{ HotFixID = 'KB5037591'; InstalledOn = '5/14/2024'; Description = 'Security Update' }}
        )
    }}
    'AntiVirusProduct|AntiSpywareProduct' {{
        if ($Namespace -match 'SecurityCenter') {{
            [PSCustomObject]@{{
                displayName = 'Windows Defender'
                instanceGuid = '{{D68DDC3A-831F-4fae-9E44-DA132C1ACF46}}'
                pathToSignedProductExe = 'windowsdefender://'
                pathToSignedReportingExe = '%ProgramFiles%\Windows Defender\MsMpeng.exe'
                productState = 397568
                timestamp = 'Mon, 01 Jan 2024 00:00:00 GMT'
            }}
        }} else {{ @() }}
    }}
    '__EventFilter|CommandLineEventConsumer|__FilterToConsumerBinding' {{
        # WMI persistence queries - return empty (no existing persistence)
        @()
    }}
    default {{ [PSCustomObject]@{{}} }}
}}
if ($List) {{
    $classStub = [PSCustomObject]@{{ __CLASS = $Class }}
    $classStub | Add-Member -MemberType ScriptMethod -Name 'Create' -Value {{
        param([string]$CommandLine, [string]$CurrentDir, $Config, [ref]$ProcessId)
        Process-CapturedLayer -Content $CommandLine -Description ""WMI $($Class) .Create() intercepted""
        return [PSCustomObject]@{{ ReturnValue = 0 }}
    }}
    return $classStub
}}
return $result
";
    }

    private const string CimProxy =
        "param([Parameter(Position=0)][string]$ClassName,[string]$Filter,[string]$ComputerName,[string]$Namespace,[string]$Query,[string[]]$Property); if ($Query -and -not $ClassName) { if ($Query -match '(?i)from\\s+(\\S+)') { $ClassName = $Matches[1] } }; return (Get-WmiObject -Class $ClassName -Namespace $Namespace)";

    /// <summary>
    /// Get-Process proxy. Returns realistic process list, returns empty for known analysis tools
    /// so malware thinks no debuggers/monitors are running.
    /// </summary>
    private static string BuildGetProcessProxy(FakeIdentity id)
    {
        return $@"
param([string[]]$Name, [int[]]$Id, [switch]$IncludeUserName)
# Anti-analysis tool check: return empty so malware thinks it's clean
$analysisTools = 'wireshark|procmon|procexp|ollydbg|x64dbg|x32dbg|windbg|ida|idaq|ghidra|fiddler|burp|httpanalyzer|tcpview|autoruns|regmon|filemon|processhacker|apimonitor|dnspy|pestudio|hiew|lordpe|die|exeinfope|vmtoolsd|vmwaretray|vboxtray|vboxservice|vmwareuser|VGAuthService|sandboxie|cuckoomon|python|perl|autoit'
if ($Name) {{
    foreach ($n in $Name) {{
        if ($n -match $analysisTools) {{ return @() }}
    }}
}}
# Return realistic process list
@(
    [PSCustomObject]@{{ Name = 'System'; Id = 4; CPU = 0; WorkingSet64 = 143360; SessionId = 0; Path = '' }},
    [PSCustomObject]@{{ Name = 'svchost'; Id = 892; CPU = 2.1; WorkingSet64 = 20971520; SessionId = 0; Path = 'C:\Windows\system32\svchost.exe' }},
    [PSCustomObject]@{{ Name = 'explorer'; Id = {id.ProcessId + 100}; CPU = 5.3; WorkingSet64 = 83886080; SessionId = 1; Path = 'C:\Windows\explorer.exe' }},
    [PSCustomObject]@{{ Name = 'msedge'; Id = {id.ProcessId + 200}; CPU = 12.7; WorkingSet64 = 209715200; SessionId = 1; Path = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe' }},
    [PSCustomObject]@{{ Name = 'SecurityHealthSystray'; Id = {id.ProcessId + 50}; CPU = 0.1; WorkingSet64 = 10485760; SessionId = 1; Path = 'C:\Windows\system32\SecurityHealthSystray.exe' }},
    [PSCustomObject]@{{ Name = 'RuntimeBroker'; Id = {id.ProcessId + 60}; CPU = 0.3; WorkingSet64 = 15728640; SessionId = 1 }},
    [PSCustomObject]@{{ Name = 'SearchHost'; Id = {id.ProcessId + 70}; CPU = 1.2; WorkingSet64 = 52428800; SessionId = 1 }},
    [PSCustomObject]@{{ Name = 'OneDrive'; Id = {id.ProcessId + 80}; CPU = 0.5; WorkingSet64 = 41943040; SessionId = 1; Path = 'C:\Program Files\Microsoft OneDrive\OneDrive.exe' }},
    [PSCustomObject]@{{ Name = 'OUTLOOK'; Id = {id.ProcessId + 300}; CPU = 3.1; WorkingSet64 = 157286400; SessionId = 1; Path = 'C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE' }},
    [PSCustomObject]@{{ Name = 'Teams'; Id = {id.ProcessId + 350}; CPU = 8.5; WorkingSet64 = 314572800; SessionId = 1 }},
    [PSCustomObject]@{{ Name = 'csrss'; Id = 720; CPU = 1.0; WorkingSet64 = 5242880; SessionId = 0 }},
    [PSCustomObject]@{{ Name = 'wininit'; Id = 680; CPU = 0; WorkingSet64 = 3145728; SessionId = 0 }},
    [PSCustomObject]@{{ Name = 'services'; Id = 780; CPU = 0.5; WorkingSet64 = 8388608; SessionId = 0 }},
    [PSCustomObject]@{{ Name = 'lsass'; Id = 820; CPU = 1.5; WorkingSet64 = 12582912; SessionId = 0 }},
    [PSCustomObject]@{{ Name = 'dwm'; Id = 1020; CPU = 4.2; WorkingSet64 = 67108864; SessionId = 1; Path = 'C:\Windows\system32\dwm.exe' }},
    [PSCustomObject]@{{ Name = 'spoolsv'; Id = 2100; CPU = 0.1; WorkingSet64 = 8388608; SessionId = 0 }}
) | Where-Object {{
    if ($Name) {{ $match = $false; foreach ($n in $Name) {{ if ($_.Name -like $n) {{ $match = $true }} }}; $match }}
    elseif ($Id) {{ $_.Id -in $Id }}
    else {{ $true }}
}}
";
    }

    /// <summary>
    /// Get-Service proxy. Returns realistic services list, explicitly excludes VM-related services.
    /// </summary>
    private static string BuildGetServiceProxy(FakeIdentity id)
    {
        return $@"
param([string]$Name, [string]$DisplayName, [switch]$DependentServices, [switch]$RequiredServices)
# Known VM services that malware checks for — never return these
$vmServices = 'vmtools|vmhgfs|vmci|VGAuth|VBoxService|VBoxSF|VBoxGuest|xennet|xenvbd|xenfilt|virtio|qemu|spice|balloon'
if ($Name -match $vmServices) {{ return $null }}
$services = @(
    [PSCustomObject]@{{ Name = 'wuauserv'; DisplayName = 'Windows Update'; Status = 'Running'; StartType = 'Manual' }},
    [PSCustomObject]@{{ Name = 'WinDefend'; DisplayName = 'Windows Defender Antivirus Service'; Status = 'Running'; StartType = 'Automatic' }},
    [PSCustomObject]@{{ Name = 'Spooler'; DisplayName = 'Print Spooler'; Status = 'Running'; StartType = 'Automatic' }},
    [PSCustomObject]@{{ Name = 'BITS'; DisplayName = 'Background Intelligent Transfer Service'; Status = 'Running'; StartType = 'Manual' }},
    [PSCustomObject]@{{ Name = 'Winmgmt'; DisplayName = 'Windows Management Instrumentation'; Status = 'Running'; StartType = 'Automatic' }},
    [PSCustomObject]@{{ Name = 'Schedule'; DisplayName = 'Task Scheduler'; Status = 'Running'; StartType = 'Automatic' }},
    [PSCustomObject]@{{ Name = 'EventLog'; DisplayName = 'Windows Event Log'; Status = 'Running'; StartType = 'Automatic' }},
    [PSCustomObject]@{{ Name = 'W32Time'; DisplayName = 'Windows Time'; Status = 'Running'; StartType = 'Manual' }},
    [PSCustomObject]@{{ Name = 'Dnscache'; DisplayName = 'DNS Client'; Status = 'Running'; StartType = 'Automatic' }},
    [PSCustomObject]@{{ Name = 'LanmanWorkstation'; DisplayName = 'Workstation'; Status = 'Running'; StartType = 'Automatic' }}
)
if ($Name) {{
    return ($services | Where-Object {{ $_.Name -like $Name -or $_.Name -eq $Name }})
}}
if ($DisplayName) {{
    return ($services | Where-Object {{ $_.DisplayName -like $DisplayName }})
}}
return $services
";
    }

    /// <summary>
    /// Get-NetAdapter proxy. Returns realistic NIC info with Dell MAC prefix.
    /// </summary>
    private static string BuildGetNetAdapterProxy(FakeIdentity id)
    {
        return $@"
param([string]$Name, [switch]$Physical)
@(
    [PSCustomObject]@{{
        Name = 'Wi-Fi'; InterfaceDescription = 'Intel(R) Wi-Fi 6 AX201 160MHz'
        Status = 'Up'; MacAddress = '{id.MacAddress}'; LinkSpeed = '866.7 Mbps'
        InterfaceIndex = 6; ifIndex = 6; MediaType = '802.11'
        PhysicalMediaType = 'Native 802.11'
        Virtual = $false
    }},
    [PSCustomObject]@{{
        Name = 'Ethernet'; InterfaceDescription = 'Intel(R) Ethernet Connection (13) I219-LM'
        Status = 'Disconnected'; MacAddress = '{id.MacAddress.Substring(0, 15)}-{(int.Parse(id.MacAddress.Substring(15, 2), System.Globalization.NumberStyles.HexNumber) + 1) % 256:X2}'
        LinkSpeed = '0 bps'
        InterfaceIndex = 12; ifIndex = 12; MediaType = '802.3'
        Virtual = $false
    }}
) | Where-Object {{
    if ($Name) {{ $_.Name -like $Name }} else {{ $true }}
}}
";
    }

    /// <summary>
    /// Get-NetIPAddress proxy.
    /// </summary>
    private static string BuildGetNetIPAddressProxy(FakeIdentity id)
    {
        return $@"
param([string]$InterfaceAlias, [string]$AddressFamily)
@(
    [PSCustomObject]@{{
        IPAddress = '{id.IpAddress}'; InterfaceAlias = 'Wi-Fi'
        InterfaceIndex = 6; PrefixLength = 24
        AddressFamily = 'IPv4'; Type = 'Unicast'
    }},
    [PSCustomObject]@{{
        IPAddress = 'fe80::1c2d:3e4f:5a6b:7c8d'; InterfaceAlias = 'Wi-Fi'
        InterfaceIndex = 6; PrefixLength = 64
        AddressFamily = 'IPv6'; Type = 'Unicast'
    }},
    [PSCustomObject]@{{
        IPAddress = '127.0.0.1'; InterfaceAlias = 'Loopback Pseudo-Interface 1'
        InterfaceIndex = 1; PrefixLength = 8
        AddressFamily = 'IPv4'; Type = 'Unicast'
    }}
) | Where-Object {{
    $match = $true
    if ($InterfaceAlias) {{ $match = $match -and ($_.InterfaceAlias -like $InterfaceAlias) }}
    if ($AddressFamily -eq 'IPv4') {{ $match = $match -and ($_.AddressFamily -eq 'IPv4') }}
    if ($AddressFamily -eq 'IPv6') {{ $match = $match -and ($_.AddressFamily -eq 'IPv6') }}
    $match
}}
";
    }

    private const string GetNetTCPConnectionProxy = @"
param([int]$LocalPort, [int]$RemotePort, [string]$State)
@(
    [PSCustomObject]@{ LocalAddress = '0.0.0.0'; LocalPort = 135; RemoteAddress = '0.0.0.0'; RemotePort = 0; State = 'Listen'; OwningProcess = 892 },
    [PSCustomObject]@{ LocalAddress = '0.0.0.0'; LocalPort = 445; RemoteAddress = '0.0.0.0'; RemotePort = 0; State = 'Listen'; OwningProcess = 4 },
    [PSCustomObject]@{ LocalAddress = '0.0.0.0'; LocalPort = 5040; RemoteAddress = '0.0.0.0'; RemotePort = 0; State = 'Listen'; OwningProcess = 7280 }
) | Where-Object {
    $match = $true
    if ($LocalPort) { $match = $match -and ($_.LocalPort -eq $LocalPort) }
    if ($State) { $match = $match -and ($_.State -eq $State) }
    $match
}
";

    private const string TestConnectionProxy = @"
param(
    [Parameter(Position=0)]
    [string]$ComputerName,
    [int]$Count = 4,
    [switch]$Quiet
)
if ($Quiet) { return $true }
1..$Count | ForEach-Object {
    [PSCustomObject]@{
        Source = $env:COMPUTERNAME; Destination = $ComputerName
        IPV4Address = '1.1.1.1'; StatusCode = 0
        ResponseTime = (Get-Random -Minimum 5 -Maximum 50)
    }
}
";

    private const string TestNetConnectionProxy = @"
param(
    [Parameter(Position=0)]
    [string]$ComputerName,
    [int]$Port,
    [switch]$InformationLevel
)
[PSCustomObject]@{
    ComputerName = $ComputerName; RemoteAddress = '1.1.1.1'; RemotePort = $Port
    InterfaceAlias = 'Wi-Fi'; SourceAddress = $env:COMPUTERNAME
    TcpTestSucceeded = $true; PingSucceeded = $true
    PingReplyDetails = [PSCustomObject]@{ RoundtripTime = (Get-Random -Minimum 5 -Maximum 50) }
}
";

    /// <summary>
    /// Get-LocalUser proxy.
    /// </summary>
    private static string BuildGetLocalUserProxy(FakeIdentity id)
    {
        return $@"
param([string]$Name, [string]$SID)
@(
    [PSCustomObject]@{{
        Name = '{id.UserName}'; FullName = '{id.UserFullName}'
        Enabled = $true; Description = ''
        SID = 'S-1-5-21-{id.ProcessId}012345-6789012345-1234567890-1001'
        LastLogon = (Get-Date).AddHours(-2)
        PasswordLastSet = (Get-Date).AddDays(-30)
    }},
    [PSCustomObject]@{{
        Name = 'Administrator'; FullName = ''
        Enabled = $false; Description = 'Built-in account for administering the computer/domain'
        SID = 'S-1-5-21-{id.ProcessId}012345-6789012345-1234567890-500'
    }},
    [PSCustomObject]@{{
        Name = 'DefaultAccount'; FullName = ''
        Enabled = $false; Description = 'A user account managed by the system.'
        SID = 'S-1-5-21-{id.ProcessId}012345-6789012345-1234567890-503'
    }}
) | Where-Object {{
    if ($Name) {{ $_.Name -like $Name }} else {{ $true }}
}}
";
    }

    private const string GetLocalGroupProxy = @"
param([string]$Name, [string]$SID)
@(
    [PSCustomObject]@{ Name = 'Administrators'; SID = 'S-1-5-32-544'; Description = 'Administrators have complete and unrestricted access' },
    [PSCustomObject]@{ Name = 'Users'; SID = 'S-1-5-32-545'; Description = 'Users are prevented from making accidental or intentional system-wide changes' },
    [PSCustomObject]@{ Name = 'Remote Desktop Users'; SID = 'S-1-5-32-555'; Description = 'Members in this group are granted the right to logon remotely' },
    [PSCustomObject]@{ Name = 'Hyper-V Administrators'; SID = 'S-1-5-32-578'; Description = 'Members of this group have complete and unrestricted access to all features of Hyper-V' }
) | Where-Object {
    if ($Name) { $_.Name -like $Name } else { $true }
}
";

    private const string GetScheduledTaskProxy = @"
param([string]$TaskName, [string]$TaskPath)
@(
    [PSCustomObject]@{ TaskName = 'MicrosoftEdgeUpdateTaskMachineCore'; TaskPath = '\'; State = 'Ready'; URI = '\MicrosoftEdgeUpdateTaskMachineCore' },
    [PSCustomObject]@{ TaskName = 'OneDrive Reporting Task'; TaskPath = '\'; State = 'Ready'; URI = '\OneDrive Reporting Task' },
    [PSCustomObject]@{ TaskName = 'WindowsDefenderScheduledScan'; TaskPath = '\Microsoft\Windows\Windows Defender\'; State = 'Ready' },
    [PSCustomObject]@{ TaskName = 'SilentCleanup'; TaskPath = '\Microsoft\Windows\DiskCleanup\'; State = 'Ready' }
) | Where-Object {
    if ($TaskName) { $_.TaskName -like $TaskName } else { $true }
}
";

    /// <summary>
    /// Get-HotFix proxy with realistic KBs.
    /// </summary>
    private static string BuildGetHotFixProxy(FakeIdentity id)
    {
        return $@"
param([string]$Id)
@(
    [PSCustomObject]@{{ Source = '{id.ComputerName}'; HotFixID = 'KB5034441'; Description = 'Security Update'; InstalledBy = 'NT AUTHORITY\SYSTEM'; InstalledOn = '1/9/2024' }},
    [PSCustomObject]@{{ Source = '{id.ComputerName}'; HotFixID = 'KB5035845'; Description = 'Update'; InstalledBy = 'NT AUTHORITY\SYSTEM'; InstalledOn = '3/12/2024' }},
    [PSCustomObject]@{{ Source = '{id.ComputerName}'; HotFixID = 'KB5037591'; Description = 'Security Update'; InstalledBy = 'NT AUTHORITY\SYSTEM'; InstalledOn = '5/14/2024' }},
    [PSCustomObject]@{{ Source = '{id.ComputerName}'; HotFixID = 'KB5039211'; Description = 'Update'; InstalledBy = 'NT AUTHORITY\SYSTEM'; InstalledOn = '6/11/2024' }},
    [PSCustomObject]@{{ Source = '{id.ComputerName}'; HotFixID = 'KB5040442'; Description = 'Security Update'; InstalledBy = 'NT AUTHORITY\SYSTEM'; InstalledOn = '7/9/2024' }}
) | Where-Object {{
    if ($Id) {{ $_.HotFixID -like $Id }} else {{ $true }}
}}
";
    }

    private const string GetWinEventProxy = @"
param([string]$LogName, [hashtable]$FilterHashtable, [int]$MaxEvents = 10)
$events = @(
    [PSCustomObject]@{ Id = 4624; LogName = 'Security'; LevelDisplayName = 'Information'; Message = 'An account was successfully logged on.'; TimeCreated = (Get-Date).AddHours(-1) },
    [PSCustomObject]@{ Id = 7045; LogName = 'System'; LevelDisplayName = 'Information'; Message = 'A service was installed in the system.'; TimeCreated = (Get-Date).AddHours(-3) },
    [PSCustomObject]@{ Id = 7001; LogName = 'System'; LevelDisplayName = 'Information'; Message = 'User Logon Notification for Customer Experience Improvement Program'; TimeCreated = (Get-Date).AddHours(-5) },
    [PSCustomObject]@{ Id = 4688; LogName = 'Security'; LevelDisplayName = 'Information'; Message = 'A new process has been created.'; TimeCreated = (Get-Date).AddHours(-1) },
    [PSCustomObject]@{ Id = 1; LogName = 'System'; LevelDisplayName = 'Information'; Message = 'The system has been started.'; TimeCreated = (Get-Date).AddDays(-3) }
)
if ($FilterHashtable) {
    if ($FilterHashtable.ContainsKey('LogName')) {
        $events = $events | Where-Object { $_.LogName -eq $FilterHashtable['LogName'] }
    }
    if ($FilterHashtable.ContainsKey('ID') -or $FilterHashtable.ContainsKey('Id')) {
        $targetId = if ($FilterHashtable.ContainsKey('ID')) { $FilterHashtable['ID'] } else { $FilterHashtable['Id'] }
        $events = $events | Where-Object { $_.Id -eq $targetId }
    }
}
if ($LogName) { $events = $events | Where-Object { $_.LogName -eq $LogName } }
$events | Select-Object -First $MaxEvents
";

    private const string GetEventLogProxy = @"
param([string]$LogName, [int]$Newest = 10, [string[]]$EntryType)
@(
    [PSCustomObject]@{ Index = 1001; EntryType = 'Information'; Source = 'Microsoft-Windows-Security-SPP'; Message = 'License activated'; TimeGenerated = (Get-Date).AddDays(-1) },
    [PSCustomObject]@{ Index = 1002; EntryType = 'Information'; Source = 'EventLog'; Message = 'The event log was started'; TimeGenerated = (Get-Date).AddDays(-2) }
)
";

    private const string NewServiceProxy = @"
param(
    [Parameter(Position=0)]
    [string]$Name,
    [string]$BinaryPathName,
    [string]$DisplayName,
    [string]$Description,
    [string]$StartupType,
    [switch]$Force
)
$parts = @(""Name: $Name"")
if ($BinaryPathName) { $parts += ""BinaryPath: $BinaryPathName"" }
if ($DisplayName) { $parts += ""DisplayName: $DisplayName"" }
if ($StartupType) { $parts += ""StartupType: $StartupType"" }
Write-Layer -Description ""New-Service intercepted: $Name"" -Content ($parts -join ""`n"") -Source ""runtime""
";

    private const string SetServiceProxy = @"
param(
    [Parameter(Position=0)]
    [string]$Name,
    [string]$DisplayName,
    [string]$Description,
    [string]$StartupType,
    [string]$Status,
    [switch]$Force
)
$parts = @(""Name: $Name"")
if ($StartupType) { $parts += ""StartupType: $StartupType"" }
if ($Status) { $parts += ""Status: $Status"" }
Write-Layer -Description ""Set-Service intercepted: $Name"" -Content ($parts -join ""`n"") -Source ""runtime""
";

    private const string ClearEventLogProxy = @"
param(
    [Parameter(Position=0)]
    [string[]]$LogName,
    [string]$ComputerName
)
$logStr = if ($LogName) { $LogName -join ', ' } else { 'all' }
Write-Layer -Description ""Clear-EventLog intercepted: $logStr"" -Content ""LogName: $logStr"" -Source ""runtime""
";

    /// <summary>
    /// Get-NetNeighbor proxy. Malware uses this for ARP-based lateral movement recon.
    /// Returns a few fake neighbors to let malware enumerate but contain it.
    /// </summary>
    private static string BuildGetNetNeighborProxy(FakeIdentity id)
    {
        return $@"
param([string]$State, [int]$InterfaceIndex)
@(
    [PSCustomObject]@{{ IPAddress = '{id.Gateway}'; LinkLayerAddress = 'A4-CF-12-{id.MacAddress.Substring(9)}'; State = 'Reachable'; InterfaceIndex = 6; InterfaceAlias = 'Wi-Fi' }},
    [PSCustomObject]@{{ IPAddress = '224.0.0.22'; LinkLayerAddress = '01-00-5E-00-00-16'; State = 'Permanent'; InterfaceIndex = 6; InterfaceAlias = 'Wi-Fi' }}
) | Where-Object {{
    if ($State) {{ $_.State -eq $State }} else {{ $true }}
}}
";
    }

    /// <summary>
    /// Get-PhysicalDisk proxy. Malware checks disk size (< 80GB = VM indicator).
    /// Returns realistic NVMe SSD to pass disk size checks.
    /// </summary>
    private static string BuildGetPhysicalDiskProxy(FakeIdentity id)
    {
        return $@"
param([int]$DeviceID)
@(
    [PSCustomObject]@{{
        DeviceID = 0
        FriendlyName = '{id.DiskModel}'
        MediaType = 'SSD'
        BusType = 'NVMe'
        Size = {id.DiskSizeBytes}
        HealthStatus = 'Healthy'
        OperationalStatus = 'OK'
        SerialNumber = '{id.DiskSerial}'
    }}
) | Where-Object {{
    if ($PSBoundParameters.ContainsKey('DeviceID')) {{ $_.DeviceID -eq $DeviceID }} else {{ $true }}
}}
";
    }

    /// <summary>
    /// Set-WmiInstance proxy. Captures WMI persistence (event filters, consumers, bindings)
    /// as layers for analysis.
    /// </summary>
    private const string SetWmiInstanceProxy = @"
param(
    [Parameter(Position=0)]
    [string]$Class,
    [string]$Namespace,
    [hashtable]$Arguments,
    [switch]$PutType
)
$parts = @(""Class: $Class"")
if ($Namespace) { $parts += ""Namespace: $Namespace"" }
if ($Arguments) {
    foreach ($key in $Arguments.Keys) {
        $val = $Arguments[$key]
        if ($val -is [string] -and $val.Length -gt 200) { $val = $val.Substring(0, 200) + '...' }
        $parts += ""  $key = $val""
    }
}
Write-Layer -Description ""Set-WmiInstance intercepted: $Class"" -Content ($parts -join ""`n"") -Source ""runtime""
# Return a stub object so bindings can reference it
[PSCustomObject]@{ __CLASS = $Class; __PATH = ""\\.\root\subscription:$Class.Name='stub'"" }
";

    /// <summary>
    /// Register-WmiEvent proxy. Captures event subscription attempts.
    /// </summary>
    private const string RegisterWmiEventProxy = @"
param(
    [string]$Query,
    [scriptblock]$Action,
    [string]$SourceIdentifier,
    [string]$Namespace,
    [int]$Timeout
)
$parts = @()
if ($Query) { $parts += ""Query: $Query"" }
if ($Action) { $parts += ""Action: $($Action.ToString())"" }
if ($SourceIdentifier) { $parts += ""SourceIdentifier: $SourceIdentifier"" }
if ($Namespace) { $parts += ""Namespace: $Namespace"" }
Write-Layer -Description ""Register-WmiEvent intercepted"" -Content ($parts -join ""`n"") -Source ""runtime""
";
}
