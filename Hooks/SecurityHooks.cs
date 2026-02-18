using System.Management.Automation.Runspaces;

namespace PsDecode.Hooks;

/// <summary>
/// Security hooks: ConvertTo-SecureString, Add-Type, Set-MpPreference, Add-MpPreference.
/// </summary>
public static class SecurityHooks
{
    public static void Register(InitialSessionState iss)
    {
        iss.Commands.Add(new SessionStateFunctionEntry("ConvertTo-SecureString", SecureStringProxy));
        iss.Commands.Add(new SessionStateFunctionEntry("Add-Type", AddTypeProxy));
        iss.Commands.Add(new SessionStateFunctionEntry("Set-MpPreference", MpPrefProxy));
        iss.Commands.Add(new SessionStateFunctionEntry("Add-MpPreference", MpPrefProxy));
    }

    private const string SecureStringProxy = @"
param(
    [Parameter(Position=0, Mandatory=$true)]
    [string]$String,
    [byte[]]$Key,
    [System.Security.SecureString]$SecureKey,
    [switch]$AsPlainText,
    [switch]$Force
)

if ($AsPlainText) {
    Process-CapturedLayer -Content $String -Description ""ConvertTo-SecureString -AsPlainText""
    try {
        return (Microsoft.PowerShell.Security\ConvertTo-SecureString -String $String -AsPlainText -Force)
    } catch {
        return (Microsoft.PowerShell.Security\ConvertTo-SecureString -String ""dummy"" -AsPlainText -Force)
    }
}

if ($null -ne $Key -and $Key.Length -gt 0) {
    try {
        $ss = Microsoft.PowerShell.Security\ConvertTo-SecureString -String $String -Key $Key
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($ss)
        $plaintext = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)

        if (-not [string]::IsNullOrEmpty($plaintext)) {
            Process-CapturedLayer -Content $plaintext -Description ""SecureString decrypted with AES key""
        }
        return $ss
    } catch {}
}

try {
    return (Microsoft.PowerShell.Security\ConvertTo-SecureString @PSBoundParameters)
} catch {
    return (Microsoft.PowerShell.Security\ConvertTo-SecureString -String ""dummy"" -AsPlainText -Force)
}
";

    private const string AddTypeProxy = @"
param(
    [Parameter(Position=0)]
    [string]$TypeDefinition,
    [string]$Language,
    [string[]]$ReferencedAssemblies,
    [string]$Name,
    [string]$Namespace,
    [string]$MemberDefinition,
    [switch]$PassThru,
    [string]$AssemblyName,
    [string]$Path,
    [string[]]$UsingNamespace
)
if (-not [string]::IsNullOrWhiteSpace($TypeDefinition)) {
    Write-Layer -Description ""Add-Type TypeDefinition captured"" -Content $TypeDefinition -Source ""runtime""
}
if (-not [string]::IsNullOrWhiteSpace($MemberDefinition)) {
    Write-Layer -Description ""Add-Type MemberDefinition captured"" -Content $MemberDefinition -Source ""runtime""
}

$compiled = $null
try {
    if ($script:RealAddType) {
        $compileParams = @{ PassThru = $true }
        if (-not [string]::IsNullOrWhiteSpace($TypeDefinition)) {
            $compileParams['TypeDefinition'] = $TypeDefinition
        } elseif (-not [string]::IsNullOrWhiteSpace($MemberDefinition)) {
            $compileParams['MemberDefinition'] = $MemberDefinition
            if ($Name) { $compileParams['Name'] = $Name }
            if ($Namespace) { $compileParams['Namespace'] = $Namespace }
            if ($UsingNamespace) { $compileParams['UsingNamespace'] = $UsingNamespace }
        }
        if ($ReferencedAssemblies) { $compileParams['ReferencedAssemblies'] = $ReferencedAssemblies }

        $compiled = & $script:RealAddType @compileParams
        if ($compiled) {
            try {
                $asm = if ($compiled -is [array]) { $compiled[0].Assembly } else { $compiled.Assembly }
                if ($asm -and $asm.Location -and (Test-Path $asm.Location)) {
                    $asmBytes = [System.IO.File]::ReadAllBytes($asm.Location)
                    $asmName = [System.IO.Path]::GetFileName($asm.Location)
                    Write-Layer -Description ""Compiled .NET assembly: $asmName"" -BinaryContent $asmBytes -Source ""runtime""
                }
            } catch {}
        }
    }
} catch {}

if ($PassThru) {
    if ($compiled) { return $compiled }
    return [PSCustomObject]@{}
}
if ($compiled) { return }
";

    private const string MpPrefProxy = @"
param(
    [string[]]$ExclusionPath, [string[]]$ExclusionExtension, [string[]]$ExclusionProcess,
    [bool]$DisableRealtimeMonitoring, [bool]$DisableIOAVProtection,
    [bool]$DisableBehaviorMonitoring, [bool]$DisableBlockAtFirstSeen,
    [string]$ErrorAction
)
$parts = @()
if ($ExclusionPath) { $parts += ""ExclusionPath: $($ExclusionPath -join ', ')"" }
if ($ExclusionExtension) { $parts += ""ExclusionExtension: $($ExclusionExtension -join ', ')"" }
if ($ExclusionProcess) { $parts += ""ExclusionProcess: $($ExclusionProcess -join ', ')"" }
if ($DisableRealtimeMonitoring) { $parts += ""DisableRealtimeMonitoring"" }
if ($parts.Count -gt 0) {
    Write-Layer -Description ""Defender evasion: $($MyInvocation.InvocationName)"" -Content ($parts -join ""`n"") -Source ""runtime""
}
";
}
