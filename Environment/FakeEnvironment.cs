namespace PsDecode.Environment;

/// <summary>
/// Generates the PowerShell script that sets up the fake Windows environment:
/// fakeRoot directory tree, PSDrive C:, env vars, PSVersionTable, registry stubs.
/// All values sourced from FakeIdentity for realistic, randomized fingerprinting.
/// </summary>
public static class FakeEnvironment
{
    public static string BuildEnvScript(string escapedFakeRoot, FakeIdentity id)
    {
        return $@"
# Create fake Windows directory tree so path operations succeed on Linux
$fakeRoot = '{escapedFakeRoot}'
foreach ($d in @(
    'Windows\System32\WindowsPowerShell\v1.0',
    'Windows\System32\config',
    'Windows\System32\drivers',
    'Windows\System32\wbem',
    'Windows\system32',
    'Windows\Temp',
    'Windows\Prefetch',
    'Users\{id.UserName}\AppData\Local\Temp',
    'Users\{id.UserName}\AppData\Local\Microsoft\Edge\User Data\Default',
    'Users\{id.UserName}\AppData\Local\Google\Chrome\User Data\Default',
    'Users\{id.UserName}\AppData\Local\Mozilla\Firefox\Profiles',
    'Users\{id.UserName}\AppData\Local\Microsoft\Windows\INetCache',
    'Users\{id.UserName}\AppData\Local\Microsoft\Windows\History',
    'Users\{id.UserName}\AppData\Local\Microsoft\Credentials',
    'Users\{id.UserName}\AppData\Local\Microsoft\Vault',
    'Users\{id.UserName}\AppData\Local\Packages',
    'Users\{id.UserName}\AppData\Roaming\Microsoft\Windows\Recent',
    'Users\{id.UserName}\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup',
    'Users\{id.UserName}\AppData\Roaming\Microsoft\Credentials',
    'Users\{id.UserName}\AppData\Roaming\Mozilla\Firefox\Profiles',
    'Users\{id.UserName}\Desktop',
    'Users\{id.UserName}\Documents',
    'Users\{id.UserName}\Downloads',
    'Users\Public\Desktop',
    'Users\Public\Documents',
    'ProgramData\Microsoft\Windows Defender',
    'ProgramData\Microsoft\Windows\Start Menu\Programs',
    'Program Files\Microsoft Office\root\Office16',
    'Program Files\Microsoft OneDrive',
    'Program Files\Windows Defender',
    'Program Files\Common Files',
    'Program Files (x86)\Microsoft\Edge\Application',
    'Program Files (x86)\Common Files'
)) {{
    $full = Join-Path $fakeRoot $d
    if (-not (Test-Path $full)) {{ [System.IO.Directory]::CreateDirectory($full) | Out-Null }}
}}

# Create a PSDrive for C: on Linux so C:\... paths resolve
if (-not (Get-PSDrive -Name 'C' -ErrorAction SilentlyContinue)) {{
    New-PSDrive -Name 'C' -PSProvider FileSystem -Root $fakeRoot -Scope Global -ErrorAction SilentlyContinue | Out-Null
}}

# Environment variables — realistic corporate Windows 10 workstation
$env:COMSPEC = 'C:\Windows\system32\cmd.exe'
$env:ComSpec = 'C:\Windows\system32\cmd.exe'
$env:SystemRoot = 'C:\Windows'
$env:windir = 'C:\Windows'
$env:SystemDrive = 'C:'
$env:TEMP = 'C:\Users\{id.UserName}\AppData\Local\Temp'
$env:TMP = 'C:\Users\{id.UserName}\AppData\Local\Temp'
$env:APPDATA = 'C:\Users\{id.UserName}\AppData\Roaming'
$env:LOCALAPPDATA = 'C:\Users\{id.UserName}\AppData\Local'
$env:USERPROFILE = 'C:\Users\{id.UserName}'
$env:HOMEDRIVE = 'C:'
$env:HOMEPATH = '\Users\{id.UserName}'
$env:ProgramFiles = 'C:\Program Files'
$env:ProgramData = 'C:\ProgramData'
$env:PUBLIC = 'C:\Users\Public'
$env:COMPUTERNAME = '{id.ComputerName}'
$env:USERNAME = '{id.UserName}'
$env:USERDOMAIN = '{id.Domain}'
$env:USERDOMAIN_ROAMINGPROFILE = '{id.Domain}'
$env:USERDNSDOMAIN = '{id.DnsDomain}'
$env:LOGONSERVER = '\\DC01'
$env:PROCESSOR_ARCHITECTURE = 'AMD64'
$env:PROCESSOR_IDENTIFIER = '{id.ProcessorName}'
$env:PROCESSOR_LEVEL = '6'
$env:PROCESSOR_REVISION = '9c04'
$env:OS = 'Windows_NT'
$env:NUMBER_OF_PROCESSORS = '{id.ProcessorThreads}'
$env:PATHEXT = '.COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC;.CPL'
$env:PSModulePath = 'C:\Users\{id.UserName}\Documents\WindowsPowerShell\Modules;C:\Program Files\WindowsPowerShell\Modules;C:\Windows\system32\WindowsPowerShell\v1.0\Modules'
$env:CommonProgramFiles = 'C:\Program Files\Common Files'
$env:ALLUSERSPROFILE = 'C:\ProgramData'
$env:DriverData = 'C:\Windows\System32\Drivers\DriverData'

# Note: $PSHOME, $ShellId, $PSVersionTable are read-only automatic variables.
# Use try/catch to set them silently (they'll keep their host engine values).
try {{ $global:PSHOME = 'C:\Windows\System32\WindowsPowerShell\v1.0' }} catch {{}}
try {{ $global:ShellId = 'Microsoft.PowerShell' }} catch {{}}
try {{ $global:PSVersionTable = @{{
    PSVersion = [version]'5.1.19041.1'
    PSEdition = 'Desktop'
    PSCompatibleVersions = @([version]'1.0', [version]'2.0', [version]'3.0', [version]'4.0', [version]'5.0', [version]'5.1.19041.1')
    BuildVersion = [version]'10.0.19041.1'
    CLRVersion = [version]'4.0.30319.42000'
    WSManStackVersion = [version]'3.0'
    PSRemotingProtocolVersion = [version]'2.3'
    SerializationVersion = [version]'1.1.0.1'
}} }} catch {{}}

# Fake registry — used by $script:FakeRegistry for registry-reading proxies
$script:FakeRegistry = @{{
    'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' = @{{
        ProductName = 'Windows 10 Pro'
        CurrentVersion = '6.3'
        CurrentBuild = '19045'
        CurrentBuildNumber = '19045'
        EditionID = 'Professional'
        InstallationType = 'Client'
        RegisteredOwner = '{id.UserFullName}'
        RegisteredOrganization = '{id.Domain}'
        ComputerName = '{id.ComputerName}'
        BuildLab = '19041.vb_release.191206-1406'
        BuildLabEx = '19041.1.amd64fre.vb_release.191206-1406'
        ReleaseId = '2009'
        DisplayVersion = '22H2'
        UBR = 4522
        InstallDate = {(int)(id.InstallDate - new System.DateTime(1970, 1, 1)).TotalSeconds}
    }}
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion' = @{{
        ProgramFilesDir = 'C:\Program Files'
        CommonFilesDir = 'C:\Program Files\Common Files'
        ProgramFilesPath = 'C:\Program Files'
        DevicePath = 'C:\Windows\inf'
    }}
    'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName' = @{{
        ComputerName = '{id.ComputerName}'
    }}
    'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' = @{{
        HostName = '{id.ComputerName}'
        Domain = '{id.DnsDomain}'
        DhcpDomain = '{id.DnsDomain}'
        NV Hostname = '{id.ComputerName}'
    }}
    'HKLM:\HARDWARE\DESCRIPTION\System\BIOS' = @{{
        SystemManufacturer = 'Dell Inc.'
        SystemProductName = 'Latitude 5520'
        SystemVersion = 'Not Specified'
        BIOSVendor = 'Dell Inc.'
        BIOSVersion = '1.25.0'
        BIOSReleaseDate = '03/15/2024'
        SystemFamily = 'Latitude'
    }}
    'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0' = @{{
        ProcessorNameString = '{id.ProcessorName}'
        Identifier = 'Intel64 Family 6 Model 140 Stepping 1'
        VendorIdentifier = 'GenuineIntel'
        '~MHz' = 3000
    }}
    'HKLM:\SOFTWARE\Microsoft\Cryptography' = @{{
        MachineGuid = '{id.Uuid.ToLower()}'
    }}
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders' = @{{
        Desktop = 'C:\Users\{id.UserName}\Desktop'
        Personal = 'C:\Users\{id.UserName}\Documents'
        'Local AppData' = 'C:\Users\{id.UserName}\AppData\Local'
        AppData = 'C:\Users\{id.UserName}\AppData\Roaming'
        Startup = 'C:\Users\{id.UserName}\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
    }}
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' = @{{
        Desktop = '%USERPROFILE%\Desktop'
        Personal = '%USERPROFILE%\Documents'
        'Local AppData' = '%USERPROFILE%\AppData\Local'
        AppData = '%USERPROFILE%\AppData\Roaming'
        Startup = '%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
    }}
}}

# Redirect .NET and PowerShell working directories into the fakeRoot
[System.IO.Directory]::SetCurrentDirectory('{escapedFakeRoot}')
Set-Location 'C:\'
";
    }

    /// <summary>
    /// Returns the process-level environment variables to set before runspace creation.
    /// These ensure $env:FOO resolves correctly regardless of case on Linux.
    /// </summary>
    public static Dictionary<string, string> GetProcessEnvVars(FakeIdentity id)
    {
        return new Dictionary<string, string>
        {
            ["COMSPEC"] = @"C:\Windows\system32\cmd.exe",
            ["ComSpec"] = @"C:\Windows\system32\cmd.exe",
            ["comspec"] = @"C:\Windows\system32\cmd.exe",
            ["SystemRoot"] = @"C:\Windows",
            ["windir"] = @"C:\Windows",
            ["SystemDrive"] = "C:",
            ["TEMP"] = $@"C:\Users\{id.UserName}\AppData\Local\Temp",
            ["TMP"] = $@"C:\Users\{id.UserName}\AppData\Local\Temp",
            ["APPDATA"] = $@"C:\Users\{id.UserName}\AppData\Roaming",
            ["LOCALAPPDATA"] = $@"C:\Users\{id.UserName}\AppData\Local",
            ["USERPROFILE"] = $@"C:\Users\{id.UserName}",
            ["HOMEDRIVE"] = "C:",
            ["HOMEPATH"] = $@"\Users\{id.UserName}",
            ["ProgramFiles"] = @"C:\Program Files",
            ["ProgramData"] = @"C:\ProgramData",
            ["PUBLIC"] = @"C:\Users\Public",
            ["COMPUTERNAME"] = id.ComputerName,
            ["USERNAME"] = id.UserName,
            ["USERDOMAIN"] = id.Domain,
            ["USERDNSDOMAIN"] = id.DnsDomain,
            ["LOGONSERVER"] = @"\\DC01",
            ["PROCESSOR_ARCHITECTURE"] = "AMD64",
            ["PROCESSOR_IDENTIFIER"] = id.ProcessorName,
            ["OS"] = "Windows_NT",
            ["NUMBER_OF_PROCESSORS"] = id.ProcessorThreads.ToString(),
            ["PATHEXT"] = ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC;.CPL",
            ["CommonProgramFiles"] = @"C:\Program Files\Common Files",
            ["ALLUSERSPROFILE"] = @"C:\ProgramData",
        };
    }
}
