using System.Management.Automation.Runspaces;

namespace PsDecode.Hooks;

/// <summary>
/// Core execution hooks: IEX, Invoke-Command, Start-Process, powershell/cmd interceptors.
/// </summary>
public static class CommandHooks
{
    public static void Register(InitialSessionState iss)
    {
        // Invoke-Expression (the core hook)
        iss.Commands.Add(new SessionStateFunctionEntry("Invoke-Expression", IexProxy));

        // Invoke-Command
        iss.Commands.Add(new SessionStateFunctionEntry("Invoke-Command", InvokeCommandProxy));

        // Start-Process
        iss.Commands.Add(new SessionStateFunctionEntry("Start-Process", StartProcessProxy));

        // powershell / powershell.exe / pwsh / pwsh.exe
        foreach (var name in new[] { "powershell", "powershell.exe", "pwsh", "pwsh.exe" })
            iss.Commands.Add(new SessionStateFunctionEntry(name, PsProxy));

        // cmd / cmd.exe
        foreach (var name in new[] { "cmd", "cmd.exe" })
            iss.Commands.Add(new SessionStateFunctionEntry(name, CmdProxy));

        // Get-Command (intercept wildcard resolution used to find IEX)
        iss.Commands.Add(new SessionStateFunctionEntry("Get-Command", GetCommandProxy));

        // Script hosts and LOLBins
        foreach (var name in new[] {
            "mshta", "mshta.exe", "wscript", "wscript.exe", "cscript", "cscript.exe",
            "regsvr32", "regsvr32.exe", "rundll32", "rundll32.exe",
            "certutil", "certutil.exe", "bitsadmin", "bitsadmin.exe",
            "schtasks", "schtasks.exe", "attrib", "attrib.exe",
            "net", "net.exe", "netsh", "netsh.exe",
            "sc", "sc.exe", "reg", "reg.exe",
            "curl", "curl.exe", "wget", "wget.exe"
        })
        {
            iss.Commands.Add(new SessionStateFunctionEntry(name, ScriptHostProxy));
        }
    }

    private const string IexProxy = @"
param(
    [Parameter(Mandatory=$true, Position=0, ValueFromPipeline=$true)]
    [string]$Command
)
Process {
    # Skip serialized response objects (noise from IEX(Invoke-WebRequest ...))
    if ($Command -match '^\@\{StatusCode=') { return }
    if ([string]::IsNullOrWhiteSpace($Command)) { return }

    # Try to decode if content is pure base64 (IEX of encoded string)
    $decoded = $null
    $trimCmd = $Command.Trim()
    if ($trimCmd -match '^[A-Za-z0-9+/]{20,}=*$') {
        try {
            $bytes = [System.Convert]::FromBase64String($trimCmd)
            if ($bytes.Length -gt 4) {
                $nullCount = 0
                $checkLen = [Math]::Min($bytes.Length, 20)
                for ($bi = 1; $bi -lt $checkLen; $bi += 2) {
                    if ($bytes[$bi] -eq 0) { $nullCount++ }
                }
                if ($nullCount -ge ($checkLen / 4)) {
                    $decoded = [System.Text.Encoding]::Unicode.GetString($bytes)
                } else {
                    $decoded = [System.Text.Encoding]::UTF8.GetString($bytes)
                }
            }
        } catch {}
    }

    if ($decoded -and $decoded.Length -ge 4) {
        Process-CapturedLayer -Content $decoded -Description ""IEX intercepted — base64 decoded (layer $($script:LayerCount + 1))""
    } else {
        Process-CapturedLayer -Content $Command -Description ""IEX intercepted (layer $($script:LayerCount + 1))""
    }
}
";

    private const string InvokeCommandProxy = @"
param(
    [Parameter(Position=0)]
    [scriptblock]$ScriptBlock,
    [string]$ComputerName,
    [object[]]$ArgumentList
)
if ($null -ne $ScriptBlock) {
    $text = $ScriptBlock.ToString()
    Process-CapturedLayer -Content $text -Description ""Invoke-Command ScriptBlock intercepted""
}
";

    private const string StartProcessProxy = @"
param(
    [Parameter(Position=0)]
    [string]$FilePath,
    [Parameter(Position=1)]
    [object]$ArgumentList,
    [switch]$NoNewWindow,
    [switch]$Wait,
    [string]$WindowStyle,
    [string]$RedirectStandardOutput,
    [string]$RedirectStandardError,
    [switch]$PassThru
)
$argStr = if ($ArgumentList -is [array]) { $ArgumentList -join ' ' } else { ""$ArgumentList"" }
$exe = [System.IO.Path]::GetFileNameWithoutExtension($FilePath).ToLower()
if ($exe -eq 'powershell' -or $exe -eq 'pwsh' -or $exe -eq 'cmd') {
    Parse-PowerShellArgs -ArgString $argStr -Source ""Start-Process""
} elseif ($exe -eq 'mshta' -or $exe -eq 'wscript' -or $exe -eq 'cscript' -or
          $exe -eq 'regsvr32' -or $exe -eq 'rundll32' -or $exe -eq 'certutil' -or
          $exe -eq 'bitsadmin') {
    Process-CapturedLayer -Content ""$FilePath $argStr"" -Description ""Start-Process LOLBin intercepted: $exe""
} else {
    $content = if ($argStr) { ""$FilePath $argStr"" } else { ""$FilePath"" }
    Process-CapturedLayer -Content $content -Description ""Start-Process intercepted: $FilePath""
}
";

    private const string PsProxy = @"
$argStr = $args -join ' '
Parse-PowerShellArgs -ArgString $argStr -Source ""powershell.exe""
";

    private const string CmdProxy = @"
$argStr = $args -join ' '
if ($argStr -match '(?i)/c\s+(.+)$') {
    $cmd = $Matches[1].Trim()
    if ($cmd -match '(?i)powershell|pwsh') {
        Parse-PowerShellArgs -ArgString $cmd -Source ""cmd.exe /c""
    } else {
        Process-CapturedLayer -Content $cmd -Description ""cmd.exe /c intercepted""
    }
}
";

    private const string GetCommandProxy = @"
param(
    [Parameter(Position=0)]
    [string]$Name,
    [switch]$All,
    [string]$CommandType,
    [string]$Module,
    [string[]]$ArgumentList
)
# Call the real Get-Command via the core module
$realCmd = Microsoft.PowerShell.Core\Get-Command @PSBoundParameters -ErrorAction SilentlyContinue
if ($null -ne $realCmd -and $Name -match '\*') {
    # Wildcard resolution — check if it resolved to an execution command
    $resolved = if ($realCmd -is [array]) { $realCmd } else { @($realCmd) }
    foreach ($r in $resolved) {
        $rName = $r.Name
        if ($rName -match '(?i)invoke-expression|iex') {
            Write-Layer -Description ""Get-Command wildcard resolved to IEX: $Name -> $rName"" -Content ""Get-Command $Name resolved to $rName"" -Source ""runtime""
            # Return our IEX proxy function instead of the real cmdlet
            return Get-Command -Name 'Invoke-Expression' -ErrorAction SilentlyContinue
        }
    }
}
return $realCmd
";

    private const string ScriptHostProxy = @"
$argStr = $args -join ' '
Process-CapturedLayer -Content $argStr -Description ""Script host intercepted: $($MyInvocation.InvocationName)""
";
}
