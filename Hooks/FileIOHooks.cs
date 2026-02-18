using System.Management.Automation.Runspaces;

namespace PsDecode.Hooks;

/// <summary>
/// File I/O hooks: Set-Content, Out-File, Copy-Item, Move-Item, Rename-Item, Get-Content,
/// and registry-aware New-Item, New-ItemProperty, Set-ItemProperty, Get-ItemProperty,
/// Remove-Item, Remove-ItemProperty, Test-Path.
/// </summary>
public static class FileIOHooks
{
    public static void Register(InitialSessionState iss)
    {
        iss.Commands.Add(new SessionStateFunctionEntry("Set-Content", SetContentProxy));
        iss.Commands.Add(new SessionStateFunctionEntry("Add-Content", AddContentProxy));
        iss.Commands.Add(new SessionStateFunctionEntry("Out-File", OutFileProxy));
        iss.Commands.Add(new SessionStateFunctionEntry("Copy-Item", CopyItemProxy));
        iss.Commands.Add(new SessionStateFunctionEntry("Move-Item", MoveItemProxy));
        iss.Commands.Add(new SessionStateFunctionEntry("Rename-Item", RenameItemProxy));
        iss.Commands.Add(new SessionStateFunctionEntry("Get-Content", GetContentProxy));
        iss.Commands.Add(new SessionStateFunctionEntry("Start-BitsTransfer", BitsTransferProxy));

        // Registry-aware proxies
        iss.Commands.Add(new SessionStateFunctionEntry("New-Item", NewItemProxy));
        iss.Commands.Add(new SessionStateFunctionEntry("New-ItemProperty", NewItemPropertyProxy));
        iss.Commands.Add(new SessionStateFunctionEntry("Set-ItemProperty", SetItemPropertyProxy));
        iss.Commands.Add(new SessionStateFunctionEntry("Get-ItemProperty", GetItemPropertyProxy));
        iss.Commands.Add(new SessionStateFunctionEntry("Remove-Item", RemoveItemProxy));
        iss.Commands.Add(new SessionStateFunctionEntry("Remove-ItemProperty", RemoveItemPropertyProxy));
        iss.Commands.Add(new SessionStateFunctionEntry("Test-Path", TestPathProxy));
    }

    private const string SetContentProxy = @"
param(
    [Parameter(Position=0)]
    [string]$Path,
    [Parameter(ValueFromPipeline=$true)]
    [object]$Value,
    [string]$Encoding,
    [switch]$Force,
    [switch]$NoClobber,
    [string]$LiteralPath
)
begin { $allContent = @() }
process { if ($Value) { $allContent += $Value } }
end {
    $target = if ($Path) { $Path } else { $LiteralPath }
    $content = $allContent -join ""`n""
    if ($content.Length -gt 0 -and $target -and -not $target.StartsWith($script:OutputDir)) {
        Write-Layer -Description ""File write intercepted: $target"" -Content $content -Source ""runtime""
    }
    try { Microsoft.PowerShell.Management\Set-Content @PSBoundParameters } catch {}
}
";

    private const string AddContentProxy = @"
param(
    [Parameter(Position=0)]
    [string]$Path,
    [Parameter(ValueFromPipeline=$true)]
    [object]$Value,
    [string]$Encoding,
    [switch]$Force,
    [string]$LiteralPath
)
begin { $allContent = @() }
process { if ($Value) { $allContent += $Value } }
end {
    $target = if ($Path) { $Path } else { $LiteralPath }
    $content = $allContent -join ""`n""
    if ($content.Length -gt 0 -and $target -and -not $target.StartsWith($script:OutputDir)) {
        Write-Layer -Description ""Add-Content intercepted: $target"" -Content $content -Source ""runtime""
    }
    try { Microsoft.PowerShell.Management\Add-Content @PSBoundParameters } catch {}
}
";

    private const string BitsTransferProxy = @"
param(
    [Parameter(Position=0)]
    [string]$Source,
    [Parameter(Position=1)]
    [string]$Destination,
    [string]$TransferType,
    [switch]$Asynchronous,
    [string]$ProxyUsage
)
$detail = ""Source: $Source""
if ($Destination) { $detail += ""`nDestination: $Destination"" }
if ($TransferType) { $detail += ""`nTransferType: $TransferType"" }
Write-Layer -Description ""Start-BitsTransfer intercepted: $Source"" -Content $detail -Source ""runtime""
";

    private const string OutFileProxy = @"
param(
    [Parameter(Position=0)]
    [string]$FilePath,
    [Parameter(ValueFromPipeline=$true)]
    [object]$InputObject,
    [string]$Encoding,
    [switch]$Append,
    [switch]$Force,
    [switch]$NoClobber,
    [int]$Width,
    [string]$LiteralPath
)
begin { $allContent = @() }
process { if ($InputObject) { $allContent += $InputObject } }
end {
    $target = if ($FilePath) { $FilePath } else { $LiteralPath }
    $content = $allContent -join ""`n""
    if ($content.Length -gt 0 -and $target -and -not $target.StartsWith($script:OutputDir)) {
        Write-Layer -Description ""Out-File intercepted: $target"" -Content $content -Source ""runtime""
    }
    try { Microsoft.PowerShell.Utility\Out-File @PSBoundParameters } catch {}
}
";

    private const string CopyItemProxy = @"
param(
    [Parameter(Position=0)]
    [string]$Path,
    [Parameter(Position=1)]
    [string]$Destination,
    [switch]$Recurse,
    [switch]$Force,
    [string]$LiteralPath
)
$src = if ($Path) { $Path } else { $LiteralPath }
Write-Layer -Description ""Copy-Item intercepted: $src -> $Destination"" -Content ""Source: $src`nDestination: $Destination"" -Source ""runtime""
try { Microsoft.PowerShell.Management\Copy-Item @PSBoundParameters } catch {}
";

    private const string MoveItemProxy = @"
param(
    [Parameter(Position=0)]
    [string]$Path,
    [Parameter(Position=1)]
    [string]$Destination,
    [switch]$Force,
    [string]$LiteralPath
)
$src = if ($Path) { $Path } else { $LiteralPath }
Write-Layer -Description ""Move-Item intercepted: $src -> $Destination"" -Content ""Source: $src`nDestination: $Destination"" -Source ""runtime""
try { Microsoft.PowerShell.Management\Move-Item @PSBoundParameters } catch {}
";

    private const string RenameItemProxy = @"
param(
    [Parameter(Position=0)]
    [string]$Path,
    [Parameter(Position=1)]
    [string]$NewName,
    [switch]$Force,
    [string]$LiteralPath
)
$src = if ($Path) { $Path } else { $LiteralPath }
Write-Layer -Description ""Rename-Item intercepted: $src -> $NewName"" -Content ""Path: $src`nNewName: $NewName"" -Source ""runtime""
try { Microsoft.PowerShell.Management\Rename-Item @PSBoundParameters } catch {}
";

    private const string GetContentProxy = @"
param(
    [Parameter(Position=0)]
    [string]$Path,
    [switch]$Raw,
    [string]$Encoding,
    [string]$LiteralPath
)
$target = if ($Path) { $Path } else { $LiteralPath }
try {
    if ($target -and (Microsoft.PowerShell.Management\Test-Path $target -ErrorAction SilentlyContinue)) {
        if ($Raw) { return Microsoft.PowerShell.Management\Get-Content -Path $target -Raw }
        return Microsoft.PowerShell.Management\Get-Content -Path $target
    }
} catch {}
return """"
";

    private const string NewItemProxy = @"
param(
    [Parameter(Position=0)]
    [string]$Path,
    [string]$ItemType,
    [switch]$Force,
    [string]$Name,
    [object]$Value
)
if ($Path -match '^(HKCU|HKLM|HKCR|HKU|HKCC):') {
    $script:FakeRegistry[$Path] = @{}
    return [PSCustomObject]@{ PSPath = $Path; Name = $Name }
}
Microsoft.PowerShell.Management\New-Item @PSBoundParameters
";

    private const string NewItemPropertyProxy = @"
param(
    [Parameter(Position=0)]
    [string]$Path,
    [Parameter(Position=1)]
    [string]$Name,
    [object]$Value,
    [string]$PropertyType,
    [switch]$Force
)
if ($Path -match '^(HKCU|HKLM|HKCR|HKU|HKCC):') {
    $key = ""$Path\$Name""
    $script:FakeRegistry[$key] = $Value
    return [PSCustomObject]@{ PSPath = $Path; Name = $Name; Value = $Value }
}
Microsoft.PowerShell.Management\New-ItemProperty @PSBoundParameters
";

    private const string SetItemPropertyProxy = @"
param(
    [Parameter(Position=0)]
    [string]$Path,
    [Parameter(Position=1)]
    [string]$Name,
    [object]$Value,
    [switch]$Force
)
if ($Path -match '^(HKCU|HKLM|HKCR|HKU|HKCC):') {
    $key = ""$Path\$Name""
    $script:FakeRegistry[$key] = $Value
    return
}
Microsoft.PowerShell.Management\Set-ItemProperty @PSBoundParameters
";

    private const string GetItemPropertyProxy = @"
param(
    [Parameter(Position=0)]
    [string]$Path,
    [string]$Name
)
if ($Path -match '^(HKCU|HKLM|HKCR|HKU|HKCC):') {
    $result = [PSCustomObject]@{ PSPath = $Path }
    foreach ($k in $script:FakeRegistry.Keys) {
        if ($k -is [string] -and $k.StartsWith($Path)) {
            $propName = $k.Substring($Path.Length).TrimStart('\')
            if ($propName -and (-not $Name -or $propName -eq $Name)) {
                $result | Add-Member -NotePropertyName $propName -NotePropertyValue $script:FakeRegistry[$k] -Force
            }
        }
    }
    return $result
}
Microsoft.PowerShell.Management\Get-ItemProperty @PSBoundParameters
";

    private const string RemoveItemProxy = @"
param(
    [Parameter(Position=0)]
    [string]$Path,
    [switch]$Recurse,
    [switch]$Force
)
if ($Path -match '^(HKCU|HKLM|HKCR|HKU|HKCC):') {
    $toRemove = @($script:FakeRegistry.Keys | Where-Object { $_ -is [string] -and $_.StartsWith($Path) })
    foreach ($k in $toRemove) { $script:FakeRegistry.Remove($k) }
    return
}
Microsoft.PowerShell.Management\Remove-Item @PSBoundParameters
";

    private const string RemoveItemPropertyProxy = @"
param(
    [Parameter(Position=0)]
    [string]$Path,
    [string]$Name,
    [switch]$Force
)
if ($Path -match '^(HKCU|HKLM|HKCR|HKU|HKCC):') {
    $key = ""$Path\$Name""
    $script:FakeRegistry.Remove($key)
    return
}
Microsoft.PowerShell.Management\Remove-ItemProperty @PSBoundParameters
";

    private const string TestPathProxy = @"
param(
    [Parameter(Position=0)]
    [string]$Path,
    [string]$PathType
)
if ($Path -match '^(HKCU|HKLM|HKCR|HKU|HKCC):') {
    return $true
}
Microsoft.PowerShell.Management\Test-Path @PSBoundParameters
";
}
