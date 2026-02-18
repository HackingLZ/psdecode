using System.Management.Automation.Runspaces;

namespace PsDecode.Hooks;

/// <summary>
/// Network hooks: New-Object (WebClient, WScript.Shell, COM stubs), Invoke-WebRequest,
/// Invoke-RestMethod, Resolve-DnsName, Send-MailMessage.
/// </summary>
public static class NetworkHooks
{
    public static void Register(InitialSessionState iss)
    {
        iss.Commands.Add(new SessionStateFunctionEntry("New-Object", NewObjectProxy));
        iss.Commands.Add(new SessionStateFunctionEntry("Invoke-WebRequest", WebRequestProxy));
        iss.Commands.Add(new SessionStateFunctionEntry("Invoke-RestMethod", WebRequestProxy));
        iss.Commands.Add(new SessionStateFunctionEntry("Resolve-DnsName", DnsProxy));
        iss.Commands.Add(new SessionStateFunctionEntry("Send-MailMessage", MailProxy));
    }

    private const string NewObjectProxy = @"
param(
    [Parameter(Position=0)]
    [string]$TypeName,
    [string]$ComObject,
    [Parameter(Position=1)]
    [object[]]$ArgumentList,
    [hashtable]$Property
)

if ($ComObject) { $TypeName = $ComObject }
$typeLower = $TypeName.ToLower()

if ($typeLower -match 'net\.webclient$' -or $typeLower -match 'system\.net\.webclient$') {
    $stub = [PSCustomObject]@{}
    $stub | Add-Member -MemberType ScriptMethod -Name 'DownloadString' -Value {
        param([string]$url)
        if (-not [string]::IsNullOrWhiteSpace($url)) {
            Write-Layer -Description ""WebClient.DownloadString intercepted: $url"" -Content ""URL: $url"" -Source ""runtime""
        }
        return """"
    }
    $stub | Add-Member -MemberType ScriptMethod -Name 'DownloadFile' -Value {
        param([string]$url, [string]$path)
        if (-not [string]::IsNullOrWhiteSpace($url)) {
            Write-Layer -Description ""WebClient.DownloadFile intercepted: $url"" -Content ""URL: $url`nPath: $path"" -Source ""runtime""
        }
    }
    $stub | Add-Member -MemberType ScriptMethod -Name 'DownloadData' -Value {
        param([string]$url)
        if (-not [string]::IsNullOrWhiteSpace($url)) {
            Write-Layer -Description ""WebClient.DownloadData intercepted: $url"" -Content ""URL: $url"" -Source ""runtime""
        }
        return [byte[]]@()
    }
    $stub | Add-Member -MemberType ScriptMethod -Name 'UploadString' -Value {
        param([string]$url, [string]$data)
        Write-Layer -Description ""WebClient.UploadString intercepted: $url"" -Content ""URL: $url`nData: $data"" -Source ""runtime""
        return """"
    }
    $stub | Add-Member -MemberType ScriptMethod -Name 'UploadData' -Value {
        param([string]$url, [byte[]]$data)
        Write-Layer -Description ""WebClient.UploadData intercepted: $url"" -Content ""URL: $url`nDataLength: $($data.Length)"" -Source ""runtime""
        return [byte[]]@()
    }
    $stub | Add-Member -MemberType ScriptMethod -Name 'UploadFile' -Value {
        param([string]$url, [string]$path)
        Write-Layer -Description ""WebClient.UploadFile intercepted: $url"" -Content ""URL: $url`nFile: $path"" -Source ""runtime""
        return [byte[]]@()
    }
    $stub | Add-Member -MemberType ScriptMethod -Name 'OpenRead' -Value {
        param([string]$url)
        Write-Layer -Description ""WebClient.OpenRead intercepted: $url"" -Content ""URL: $url"" -Source ""runtime""
        return (New-Object System.IO.MemoryStream(,[byte[]]@()))
    }
    $stub | Add-Member -NotePropertyName 'Headers' -NotePropertyValue @{}
    $stub | Add-Member -NotePropertyName 'Proxy' -NotePropertyValue $null
    $stub | Add-Member -NotePropertyName 'Credentials' -NotePropertyValue $null
    $stub | Add-Member -NotePropertyName 'UseDefaultCredentials' -NotePropertyValue $false
    $stub | Add-Member -NotePropertyName 'Encoding' -NotePropertyValue ([System.Text.Encoding]::UTF8)
    return $stub
}

if ($typeLower -match 'wscript\.shell') {
    $stub = [PSCustomObject]@{}
    $stub | Add-Member -MemberType ScriptMethod -Name 'Run' -Value {
        param([string]$cmd, [int]$windowStyle, [bool]$waitOnReturn)
        if ($cmd -match '(?i)powershell') {
            Parse-PowerShellArgs -ArgString $cmd -Source ""WScript.Shell.Run""
        }
        return 0
    }
    $stub | Add-Member -MemberType ScriptMethod -Name 'Exec' -Value {
        param([string]$cmd)
        return [PSCustomObject]@{ StdOut = [PSCustomObject]@{ ReadAll = { return """" } }; ExitCode = 0 }
    }
    $stub | Add-Member -MemberType ScriptMethod -Name 'RegRead' -Value {
        param([string]$key)
        if ($script:FakeRegistry.ContainsKey($key)) { return $script:FakeRegistry[$key] }
        return """"
    }
    $stub | Add-Member -MemberType ScriptMethod -Name 'RegWrite' -Value {
        param([string]$key, [object]$value, [string]$type)
        $script:FakeRegistry[$key] = $value
    }
    $stub | Add-Member -MemberType ScriptMethod -Name 'RegDelete' -Value {
        param([string]$key)
        $script:FakeRegistry.Remove($key)
    }
    $stub | Add-Member -NotePropertyName 'CurrentDirectory' -NotePropertyValue 'C:\Windows\System32'
    $stub | Add-Member -MemberType ScriptMethod -Name 'ExpandEnvironmentStrings' -Value {
        param([string]$str)
        return $str -replace '%TEMP%','C:\Users\user\AppData\Local\Temp' `
                    -replace '%TMP%','C:\Users\user\AppData\Local\Temp' `
                    -replace '%APPDATA%','C:\Users\user\AppData\Roaming' `
                    -replace '%USERPROFILE%','C:\Users\user' `
                    -replace '%SystemRoot%','C:\Windows' `
                    -replace '%WINDIR%','C:\Windows' `
                    -replace '%ProgramFiles%','C:\Program Files' `
                    -replace '%COMPUTERNAME%','DESKTOP-SANDBOX' `
                    -replace '%USERNAME%','user'
    }
    return $stub
}

if ($typeLower -match 'scripting\.filesystemobject') {
    $stub = [PSCustomObject]@{}
    $stub | Add-Member -MemberType ScriptMethod -Name 'GetSpecialFolder' -Value {
        param([int]$folderSpec); return 'C:\Users\user\AppData\Local\Temp'
    }
    $stub | Add-Member -MemberType ScriptMethod -Name 'FileExists' -Value { param([string]$path); return $false }
    $stub | Add-Member -MemberType ScriptMethod -Name 'FolderExists' -Value { param([string]$path); return $true }
    $stub | Add-Member -MemberType ScriptMethod -Name 'CreateTextFile' -Value {
        param([string]$path, [bool]$overwrite)
        $f = [PSCustomObject]@{ Content = """" }
        $f | Add-Member -MemberType ScriptMethod -Name 'Write' -Value { param([string]$t) }
        $f | Add-Member -MemberType ScriptMethod -Name 'Close' -Value { }
        return $f
    }
    $stub | Add-Member -MemberType ScriptMethod -Name 'GetTempName' -Value {
        return ""tmp"" + (Get-Random -Maximum 99999) + "".tmp""
    }
    return $stub
}

if ($typeLower -match 'xmlhttp|msxml2' -or $typeLower -match 'microsoft\.xmlhttp') {
    $stub = [PSCustomObject]@{ Status = 200; StatusText = ""OK""; ResponseText = """"; ResponseBody = [byte[]]@() }
    $stub | Add-Member -MemberType ScriptMethod -Name 'Open' -Value { param([string]$method, [string]$url, [bool]$async) }
    $stub | Add-Member -MemberType ScriptMethod -Name 'Send' -Value { param([object]$body) }
    $stub | Add-Member -MemberType ScriptMethod -Name 'SetRequestHeader' -Value { param([string]$name, [string]$value) }
    return $stub
}

if ($typeLower -match 'adodb\.stream') {
    $stub = [PSCustomObject]@{ Type = 1; Position = 0 }
    $stub | Add-Member -MemberType ScriptMethod -Name 'Open' -Value { }
    $stub | Add-Member -MemberType ScriptMethod -Name 'Write' -Value { param([object]$data) }
    $stub | Add-Member -MemberType ScriptMethod -Name 'SaveToFile' -Value { param([string]$path, [int]$opts) }
    $stub | Add-Member -MemberType ScriptMethod -Name 'Close' -Value { }
    return $stub
}

if ($typeLower -match 'shell\.application') {
    $stub = [PSCustomObject]@{}
    $stub | Add-Member -MemberType ScriptMethod -Name 'ShellExecute' -Value {
        param([string]$file, [string]$args, [string]$dir, [string]$verb, [int]$show)
        if ($file -match '(?i)powershell|pwsh') {
            Parse-PowerShellArgs -ArgString ""$file $args"" -Source ""Shell.Application""
        }
    }
    $stub | Add-Member -MemberType ScriptMethod -Name 'Namespace' -Value {
        param([object]$folder)
        return [PSCustomObject]@{
            Items = { return @() }
            Self = [PSCustomObject]@{ Path = ""C:\Users\user"" }
        }
    }
    return $stub
}

# Default: try real New-Object for benign types
try {
    if ($ArgumentList) {
        return Microsoft.PowerShell.Utility\New-Object -TypeName $TypeName -ArgumentList $ArgumentList
    } else {
        return Microsoft.PowerShell.Utility\New-Object -TypeName $TypeName
    }
} catch {
    return [PSCustomObject]@{}
}
";

    private const string WebRequestProxy = @"
param(
    [Parameter(Position=0)]
    [string]$Uri,
    [string]$OutFile,
    [hashtable]$Headers,
    [string]$Method,
    [object]$Body,
    [string]$ContentType,
    [switch]$UseBasicParsing
)
$detail = ""URI: $Uri`nMethod: $(if ($Method) { $Method } else { 'GET' })""
if ($OutFile) { $detail += ""`nOutFile: $OutFile"" }
if ($Body) {
    $bodyStr = if ($Body -is [string]) { $Body } elseif ($Body -is [hashtable]) { ($Body | ConvertTo-Json -Compress -ErrorAction SilentlyContinue) } else { ""$Body"" }
    $detail += ""`nBody: $bodyStr""
}
Write-Layer -Description ""Web request intercepted: $Uri"" -Content $detail -Source ""runtime""
return [PSCustomObject]@{
    StatusCode = 200; Content = ''; RawContent = ''; Headers = @{}
    BaseResponse = [PSCustomObject]@{ StatusCode = 200 }
}
";

    private const string DnsProxy = @"
param(
    [Parameter(Position=0)]
    [string]$Name,
    [string]$Type,
    [string]$Server
)
$detail = ""Name: $Name""
if ($Type) { $detail += ""`nType: $Type"" }
if ($Server) { $detail += ""`nServer: $Server"" }
Write-Layer -Description ""Resolve-DnsName intercepted: $Name"" -Content $detail -Source ""runtime""
return [PSCustomObject]@{ Name = $Name; Type = if ($Type) { $Type } else { 'A' }; IPAddress = '127.0.0.1'; Strings = @() }
";

    private const string MailProxy = @"
param(
    [string]$From,
    [string[]]$To,
    [string]$Subject,
    [string]$Body,
    [string]$SmtpServer,
    [string[]]$Attachments,
    [int]$Port
)
$parts = @()
if ($From) { $parts += ""From: $From"" }
if ($To) { $parts += ""To: $($To -join ', ')"" }
if ($Subject) { $parts += ""Subject: $Subject"" }
if ($SmtpServer) { $parts += ""SMTP: $SmtpServer"" }
if ($Attachments) { $parts += ""Attachments: $($Attachments -join ', ')"" }
if ($Body) { $parts += ""Body: $Body"" }
Write-Layer -Description ""Send-MailMessage intercepted"" -Content ($parts -join ""`n"") -Source ""runtime""
";
}
