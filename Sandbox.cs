using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Text.RegularExpressions;
using PsDecode.Analysis;
using PsDecode.Environment;
using PsDecode.Hooks;

namespace PsDecode;

/// <summary>
/// Core deobfuscation engine. Creates a constrained PowerShell runspace with proxy
/// functions registered at the ISS level, executes malware scripts, and collects layers.
/// </summary>
public class Sandbox
{
    private readonly string _outputDir;
    private readonly int _timeout;
    private readonly bool _verbose;

    public Sandbox(string outputDir, int timeout, bool verbose)
    {
        _outputDir = outputDir;
        _timeout = timeout;
        _verbose = verbose;
    }

    // Shared identity for this sandbox run — consistent across all components
    private FakeIdentity? _identity;

    public void Execute(string scriptText)
    {
        // Create a randomized machine identity for this run
        _identity = new FakeIdentity();

        // Phase 1: AST pre-analysis (safe, no execution)
        AstAnalyzer.Analyze(scriptText, _outputDir);

        // Detect content type and route
        if (IsRawPsCmdLine(scriptText, out string? cmdLineArgs))
        {
            if (_verbose)
                Console.Error.WriteLine("Detected raw powershell.exe command line — extracting payload");
            LayerWriter.WriteLayer("Raw powershell.exe command line", scriptText, source: "cmdline", outDir: _outputDir);
            string escaped = cmdLineArgs!.Replace("'", "''");
            string helperScript = $"Parse-PowerShellArgs -ArgString '{escaped}' -Source 'cmdline'";
            RunInConstrainedRunspace(helperScript);
        }
        else if (IsRundll32JScript(scriptText))
        {
            if (_verbose)
                Console.Error.WriteLine("Detected rundll32 javascript wrapper — extracting embedded payload");
            // URL-decode and pass to JScript extraction
            string decoded = System.Web.HttpUtility.UrlDecode(scriptText);
            RunJScriptExtraction(decoded);
        }
        else if (IsJScript(scriptText))
        {
            if (_verbose)
                Console.Error.WriteLine("Detected JScript/VBScript wrapper — extracting embedded PowerShell");
            RunJScriptExtraction(scriptText);
        }
        else
        {
            RunInConstrainedRunspace(scriptText);
        }

        // Phase 4: Post-processing (binary extraction from text layers)
        PostProcessor.Run(_outputDir);
    }

    private void RunInConstrainedRunspace(string scriptText)
    {
        var iss = InitialSessionState.CreateDefault2();

        // Remove dangerous commands
        string[] dangerousCommands = {
            "Invoke-Item", "Invoke-WmiMethod", "Invoke-CimMethod",
            "Register-ScheduledTask", "New-ScheduledTask",
            "Restart-Computer", "Stop-Computer", "Stop-Service"
        };
        foreach (var cmd in dangerousCommands)
            iss.Commands.Remove(cmd, null);

        // Register all proxy functions (StubHooks uses FakeIdentity for randomized values)
        int currentLayerCount = LayerWriter.GetLayerCount(_outputDir);
        var id = _identity ?? new FakeIdentity();
        CommandHooks.Register(iss);
        FileIOHooks.Register(iss);
        NetworkHooks.Register(iss);
        SecurityHooks.Register(iss);
        StubHooks.Register(iss, id);

        // Set fake Windows env vars at process level (case-sensitive on Linux)
        // This ensures $env:comspec, $env:COMSPEC, $env:ComSpec all resolve
        // Values sourced from FakeIdentity for realistic randomization
        var fakeEnvVars = FakeEnvironment.GetProcessEnvVars(id);
        // Save originals for cleanup
        var savedEnvVars = new Dictionary<string, string?>();
        foreach (var (key, val) in fakeEnvVars)
        {
            savedEnvVars[key] = System.Environment.GetEnvironmentVariable(key);
            System.Environment.SetEnvironmentVariable(key, val);
        }

        // Create and open runspace with custom PSHost to intercept Read-Host/Get-Credential
        var host = new SandboxPSHost(_outputDir, _verbose);
        using var runspace = RunspaceFactory.CreateRunspace(host, iss);
        runspace.Open();

        // Set up fakeRoot
        string fakeRoot = Path.Combine(Path.GetTempPath(), $"deob_fakeroot_{Path.GetRandomFileName()}");
        string originalCwd = System.IO.Directory.GetCurrentDirectory();

        try
        {
            // Initialize helper functions and variables in the runspace
            string escapedOutDir = _outputDir.Replace("'", "''");
            string initScript = BuildInitScript(escapedOutDir, currentLayerCount);
            RunScript(runspace, initScript);

            // Create fake filesystem (directories + dummy files for anti-sandbox evasion)
            FakeFileSystem.CreateFakeRoot(fakeRoot, id);

            // Set up fake environment (uses FakeIdentity for all values)
            string escapedFakeRoot = fakeRoot.Replace("'", "''");
            string envScript = FakeEnvironment.BuildEnvScript(escapedFakeRoot, id);
            RunScript(runspace, envScript);

            // Shadow module-qualified Invoke-Expression
            RunScript(runspace, BuildModuleShadowScript());

            // Install ETS overrides for ScriptBlock.Invoke() interception
            RunScript(runspace, BuildScriptBlockInterceptScript());

            // Install assembly load hook to capture reflective payloads
            using var asmHook = new AssemblyLoadHook(_outputDir, _verbose);
            asmHook.Install();

            // Enable engine-level script block logging (fallback for & $sb)
            ScriptBlockLogger.EnableLogging(_verbose);
            using var sbLogger = new ScriptBlockLogger(_verbose);

            // Snapshot files that exist before execution (from fakeRoot setup)
            // so we only collect files that malware actually creates
            var preExistingFiles = new HashSet<string>(
                Directory.Exists(fakeRoot)
                    ? Directory.EnumerateFiles(fakeRoot, "*", SearchOption.AllDirectories)
                    : Enumerable.Empty<string>());

            // Pre-process the script
            string processedText = PreProcessScript(scriptText);

            // Start script block logger right before execution (after all init)
            sbLogger.Start();

            // Execute the malware script with timeout
            using var ps = PowerShell.Create();
            ps.Runspace = runspace;
            ps.AddScript(processedText);

            try
            {
                var asyncResult = ps.BeginInvoke();
                if (!asyncResult.AsyncWaitHandle.WaitOne(TimeSpan.FromSeconds(_timeout)))
                {
                    ps.Stop();
                    if (_verbose)
                        Console.Error.WriteLine($"Warning: Execution timed out after {_timeout}s (partial results shown)");
                }
                else
                {
                    ps.EndInvoke(asyncResult);
                }
            }
            catch { }

            // Stop logger and process captured script blocks
            sbLogger.Stop();
            ProcessCapturedScriptBlocks(sbLogger, scriptText);

            if (_verbose && ps.HadErrors)
            {
                foreach (var err in ps.Streams.Error)
                    Console.Error.WriteLine($"Runtime error: {err.Exception.Message}");
            }

            // Collect file drops from fakeRoot (only files created during execution)
            CollectFileDrops(fakeRoot, preExistingFiles);
        }
        finally
        {
            try { runspace.Close(); } catch { }
            if (Directory.Exists(fakeRoot))
            {
                try { Directory.Delete(fakeRoot, true); } catch { }
            }
            System.IO.Directory.SetCurrentDirectory(originalCwd);
            // Restore original env vars
            foreach (var (key, val) in savedEnvVars)
                System.Environment.SetEnvironmentVariable(key, val);
        }
    }

    private void RunScript(Runspace runspace, string script)
    {
        using var ps = PowerShell.Create();
        ps.Runspace = runspace;
        ps.AddScript(script);
        try { ps.Invoke(); } catch { }

        if (_verbose && ps.HadErrors)
        {
            foreach (var err in ps.Streams.Error)
                Console.Error.WriteLine($"Init error: {err.Exception.Message}");
        }
    }

    private string BuildInitScript(string escapedOutDir, int currentLayerCount)
    {
        return $@"
$script:LayerCount = {currentLayerCount}
$script:MaxLayers = 32
$script:OutputDir = '{escapedOutDir}'
$script:FakeRegistry = @{{}}
$script:SeenHashes = @{{}}
$script:SeenContent = @{{}}
$script:RealAddType = Get-Command -CommandType Cmdlet -Name 'Add-Type' -ErrorAction SilentlyContinue

function Write-Layer {{
    param(
        [string]$Description,
        [string]$Content,
        [byte[]]$BinaryContent = $null,
        [string]$Source = ""runtime""
    )

    if ($script:LayerCount -ge $script:MaxLayers) {{ return }}
    if ($null -eq $BinaryContent -and [string]::IsNullOrWhiteSpace($Content)) {{ return }}

    $dedupKey = if ($null -ne $BinaryContent) {{ ""$Description|binary:$($BinaryContent.Length)"" }} else {{ ""$Description|$Content"" }}
    if ($script:SeenHashes.ContainsKey($dedupKey)) {{ return }}
    $script:SeenHashes[$dedupKey] = $true

    # Content-only dedup: skip if identical content was already written under a different description
    # (e.g., ScriptBlock.Invoke() echoing content already captured by ScriptHost proxy)
    if ($null -eq $BinaryContent -and $Content) {{
        $contentKey = $Content.Trim()
        if ($contentKey.Length -gt 0) {{
            if ($script:SeenContent.ContainsKey($contentKey)) {{ return }}
            $script:SeenContent[$contentKey] = $true
        }}
    }}

    $script:LayerCount++
    $layerNum = $script:LayerCount

    if ($null -ne $BinaryContent -and $BinaryContent.Length -gt 0) {{
        $outFile = Join-Path $script:OutputDir ""layer_$layerNum.bin""
        ""#DESC: $Description"" | Out-File ""$outFile.desc"" -Encoding UTF8
        [System.IO.File]::WriteAllBytes($outFile, $BinaryContent)
    }} else {{
        $outFile = Join-Path $script:OutputDir ""layer_$layerNum.txt""
        $header = ""#DESC: $Description""
        $fullContent = ""$header`n$Content""
        [System.IO.File]::WriteAllText($outFile, $fullContent)
    }}

    $meta = @{{ layer = $layerNum; source = $Source; description = $Description }}
    $metaFile = Join-Path $script:OutputDir ""layer_$layerNum.meta.json""
    $meta | ConvertTo-Json -Compress | Out-File $metaFile -Encoding UTF8
}}

function Test-BinaryPayload {{
    param([string]$Data)
    if ($Data -match '^TVq[A-Za-z0-9+/]') {{ return 'pe_base64' }}
    if ($Data -match '\@\s*\(\s*(0x4[Dd],?\s*0x5[Aa]|77\s*,\s*90)') {{ return 'shellcode' }}
    return $null
}}

function Decode-Base64Safely {{
    param([string]$Text)
    $Text = $Text.Trim()
    if (($Text.StartsWith(""'"") -and $Text.EndsWith(""'"")) -or
        ($Text.StartsWith('""') -and $Text.EndsWith('""'))) {{
        $Text = $Text.Substring(1, $Text.Length - 2)
    }}
    try {{ return [System.Convert]::FromBase64String($Text) }}
    catch {{ return $null }}
}}

function Extract-ShellcodeBytes {{
    param([string]$Text)

    $hexMatches = [regex]::Matches($Text, '(?:0x[0-9A-Fa-f]{{1,2}}[\s]*[,][\s]*){{7,}}0x[0-9A-Fa-f]{{1,2}}')
    foreach ($m in $hexMatches) {{
        try {{
            $byteStrs = $m.Value -split ',' | ForEach-Object {{ $_.Trim() }}
            [byte[]]$bytes = $byteStrs | ForEach-Object {{
                if ($_ -match '^0x') {{ [Convert]::ToByte($_, 16) }} else {{ [byte]$_ }}
            }}
            if ($bytes.Length -ge 8) {{
                Write-Layer -Description ""Extracted shellcode bytes ($($bytes.Length) bytes)"" -BinaryContent $bytes -Source ""runtime""
            }}
        }} catch {{}}
    }}

    $decMatches = [regex]::Matches($Text, '(?<!\w)(?:[012]?\d{{1,2}}[\s]*,[\s]*){{7,}}[012]?\d{{1,2}}(?!\w)')
    foreach ($m in $decMatches) {{
        try {{
            $vals = $m.Value -split ',' | ForEach-Object {{ [int]($_.Trim()) }}
            if (($vals | Where-Object {{ $_ -gt 255 -or $_ -lt 0 }}).Count -eq 0) {{
                [byte[]]$bytes = $vals | ForEach-Object {{ [byte]$_ }}
                if ($bytes.Length -ge 8) {{
                    Write-Layer -Description ""Extracted byte array ($($bytes.Length) bytes)"" -BinaryContent $bytes -Source ""runtime""
                }}
            }}
        }} catch {{}}
    }}

    $hexStrMatches = [regex]::Matches($Text, '(?:\\x[0-9A-Fa-f]{{2}}){{8,}}')
    foreach ($m in $hexStrMatches) {{
        try {{
            $hex = $m.Value -replace '\\x', ''
            [byte[]]$bytes = for ($i = 0; $i -lt $hex.Length; $i += 2) {{
                [Convert]::ToByte($hex.Substring($i, 2), 16)
            }}
            if ($bytes.Length -ge 8) {{
                Write-Layer -Description ""Extracted hex-encoded shellcode ($($bytes.Length) bytes)"" -BinaryContent $bytes -Source ""runtime""
            }}
        }} catch {{}}
    }}

    $replaceChains = [regex]::Matches($Text, '[""\u0027]([^\u0027""]{{10,}})[""\u0027](?:\s*\.replace\s*\([^)]+\)\s*)+\.Split\s*\([^)]+\)')
    foreach ($m in $replaceChains) {{
        try {{
            $evalSb = [scriptblock]::Create($m.Value)
            $result = & $evalSb
            if ($result -and $result.Count -ge 4) {{
                $allValid = $true
                foreach ($v in $result) {{
                    $s = ""$v"".Trim()
                    if ($s -match '^0x[0-9A-Fa-f]{{1,2}}$') {{ continue }}
                    elseif ($s -match '^\d{{1,3}}$' -and [int]$s -le 255) {{ continue }}
                    else {{ $allValid = $false; break }}
                }}
                if ($allValid) {{
                    [byte[]]$bytes = $result | ForEach-Object {{
                        $s = ""$_"".Trim()
                        if ($s -match '^0x') {{ [Convert]::ToByte($s.Substring(2), 16) }}
                        else {{ [byte][int]$s }}
                    }}
                    if ($bytes.Length -ge 4) {{
                        Write-Layer -Description ""Extracted obfuscated byte array ($($bytes.Length) bytes)"" -BinaryContent $bytes -Source ""runtime""
                    }}
                }}
            }}
        }} catch {{}}
    }}

    if ($Text -match '\[System\.Runtime\.InteropServices\.Marshal\]::Copy\s*\(') {{
        $byteVarMatches = [regex]::Matches($Text, '\[Byte\[\]\]\s*\(([^)]+)\)\s*\.split')
        foreach ($m in $byteVarMatches) {{
            try {{
                $evalSb = [scriptblock]::Create(""[Byte[]]("" + $m.Groups[1].Value + "")"")
                $bytes = & $evalSb
                if ($bytes -and $bytes.Length -ge 4) {{
                    Write-Layer -Description ""Extracted Marshal::Copy byte array ($($bytes.Length) bytes)"" -BinaryContent $bytes -Source ""runtime""
                }}
            }} catch {{}}
        }}
    }}
}}

function Process-CapturedLayer {{
    param(
        [string]$Content,
        [string]$Description
    )

    if ([string]::IsNullOrWhiteSpace($Content)) {{ return }}
    if ($script:LayerCount -ge $script:MaxLayers) {{ return }}

    $binType = Test-BinaryPayload -Data $Content
    if ($binType -eq 'pe_base64') {{
        $bytes = Decode-Base64Safely -Text $Content
        if ($null -ne $bytes -and $bytes.Length -gt 2 -and $bytes[0] -eq 0x4D -and $bytes[1] -eq 0x5A) {{
            Write-Layer -Description ""Extracted PE payload (base64)"" -BinaryContent $bytes
            return
        }}
    }}

    Write-Layer -Description $Description -Content $Content

    Extract-ShellcodeBytes -Text $Content

    if ($script:LayerCount -lt $script:MaxLayers) {{
        try {{
            $sb = [scriptblock]::Create($Content)
            $null = $sb.Invoke() 2>$null
        }} catch {{}}
    }}
}}

function Decode-B64Payload {{
    param([string]$B64, [string]$Source, [string]$Label = ""base64 payload decoded"")
    try {{
        $bytes = [System.Convert]::FromBase64String($B64)
        if ($bytes.Length -gt 4) {{
            $nullCount = 0
            $checkLen = [Math]::Min($bytes.Length, 20)
            for ($bi = 1; $bi -lt $checkLen; $bi += 2) {{
                if ($bytes[$bi] -eq 0) {{ $nullCount++ }}
            }}
            if ($nullCount -ge ($checkLen / 4)) {{
                $decoded = [System.Text.Encoding]::Unicode.GetString($bytes)
            }} else {{
                $decoded = [System.Text.Encoding]::UTF8.GetString($bytes)
            }}
            if (-not [string]::IsNullOrWhiteSpace($decoded) -and $decoded.Length -ge 4) {{
                Process-CapturedLayer -Content $decoded -Description ""Nested $Source $Label""
            }}
        }}
    }} catch {{}}
}}

function Parse-PowerShellArgs {{
    param(
        [string]$ArgString,
        [string]$Source = ""powershell""
    )

    if ([string]::IsNullOrEmpty($ArgString)) {{ return }}

    $cleaned = $ArgString
    $cleaned = [regex]::Replace($cleaned, '(?i)[-/]w(?:i(?:n(?:d(?:o(?:w(?:s(?:t(?:y(?:l(?:e)?)?)?)?)?)?)?)?)?)?[\s]+\S+', ' ')
    $cleaned = [regex]::Replace($cleaned, '(?i)[-/](?:no(?:p(?:rofile)?|l(?:ogo)?|ni(?:nteractive)?|e(?:xit)?)|sta)\b', ' ')
    $cleaned = [regex]::Replace($cleaned, '(?i)[-/]e(?:x(?:e(?:c(?:u(?:t(?:i(?:o(?:n(?:p(?:o(?:l(?:i(?:c(?:y)?)?)?)?)?)?)?)?)?)?)?)?)?)?[\s]+\S+', ' ')
    $cleaned = [regex]::Replace($cleaned, '(?i)[-/]wind(?:ow)?[\s]+\S+', ' ')
    $cleaned = $cleaned.Trim()

    if ($cleaned -match '(?i)[-/]e(?:n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?[\s]+([A-Za-z0-9+/=]+)') {{
        $b64 = $Matches[1]
        Decode-B64Payload -B64 $b64 -Source $Source -Label ""-EncodedCommand decoded""
        return
    }}

    if ($cleaned -match '(?i)[-/]c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?[\s]+(.+)$') {{
        $cmd = $Matches[1].Trim()
        if (($cmd.StartsWith('""') -and $cmd.EndsWith('""')) -or
            ($cmd.StartsWith(""'"") -and $cmd.EndsWith(""'""))) {{
            $cmd = $cmd.Substring(1, $cmd.Length - 2)
        }} elseif ($cmd.StartsWith('""') -or $cmd.StartsWith(""'"")) {{
            $cmd = $cmd.Substring(1)
        }}
        $b64InCmd = [regex]::Matches($cmd, ""[('""""]+([A-Za-z0-9+/]{{44,}}=*)[)'\""""]"")
        foreach ($bm in $b64InCmd) {{
            Decode-B64Payload -B64 $bm.Groups[1].Value -Source $Source -Label ""-Command embedded base64""
        }}
        Process-CapturedLayer -Content $cmd -Description ""Nested $Source -Command intercepted""
        return
    }}

    if ($cleaned -match '(?i)[-/]f(?:i(?:l(?:e)?)?)?[\s]+(.+)$') {{ return }}

    $b64Matches = [regex]::Matches($ArgString, ""[('""""]+([A-Za-z0-9+/]{{44,}}=*)[)'\""""]"")
    if ($b64Matches.Count -eq 0) {{
        $b64Matches = [regex]::Matches($ArgString, '([A-Za-z0-9+/]{{60,}}=*)')
    }}
    foreach ($m in $b64Matches) {{
        $b64str = $m.Groups[1].Value
        Decode-B64Payload -B64 $b64str -Source $Source -Label ""base64 payload decoded""
    }}

    if ($ArgString.Trim().Length -gt 10) {{
        Process-CapturedLayer -Content $ArgString -Description ""Nested $Source args intercepted""
    }}
}}

Set-Alias -Name IEX -Value Invoke-Expression -Force -Scope Global
";
    }

    private static string BuildModuleShadowScript()
    {
        return @"
$wrapperModule = New-Module -Name 'Microsoft.PowerShell.Utility' -ScriptBlock {
    function Invoke-Expression {
        param(
            [Parameter(Mandatory=$true, Position=0, ValueFromPipeline=$true)]
            [string]$Command
        )
        Process {
            # Skip serialized response objects (noise from IEX(Invoke-WebRequest ...))
            if ($Command -match '^\@\{StatusCode=') { return }
            if ([string]::IsNullOrWhiteSpace($Command)) { return }

            # Try to decode if content is pure base64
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
                Process-CapturedLayer -Content $decoded -Description ""IEX intercepted — base64 decoded via module-qualified call (layer $($script:LayerCount + 1))""
            } else {
                Process-CapturedLayer -Content $Command -Description ""IEX intercepted via module-qualified call (layer $($script:LayerCount + 1))""
            }
        }
    }
    Export-ModuleMember -Function 'Invoke-Expression'
} -ErrorAction SilentlyContinue
if ($wrapperModule) {
    Import-Module $wrapperModule -Force -DisableNameChecking -ErrorAction SilentlyContinue
}
";
    }

    private static string PreProcessScript(string scriptText)
    {
        string text = scriptText;

        // Strip VBScript noise
        text = Regex.Replace(text, @"(?mi)^on error resume next\s*$", "# [vbs stripped]");
        text = Regex.Replace(text, @"(?mi)^Set\s+\w+\s*=\s*CreateObject\(.+$", "# [vbs stripped]");
        text = Regex.Replace(text, @"(?mi)^(End\s+Function|End\s+Sub)\s*$", "# [vbs stripped]");
        text = Regex.Replace(text, @"(?mi)^Function\s+\w+\(\)\s*$", "# [vbs stripped]");
        text = Regex.Replace(text, @"(?mi)^\w+\s*=\s*\w+\s*\+\s*""[^""]*""\s*$", "# [vbs stripped]");
        text = Regex.Replace(text, @"(?mi)^ChrW\(.+$", "# [vbs stripped]");
        text = Regex.Replace(text, @"(?mi)^\w+\.Run\(.+$", "# [vbs stripped]");

        // Strip backtick obfuscation: sequences of `X`Y`Z... where backticks appear before
        // most/all letters in a word. PS7 interprets `n as newline, `v as vtab, etc., but malware
        // uses backticks before every letter as obfuscation (targeting PS5 where they're identity escapes).
        // Match runs of 3+ backtick-letter pairs and strip all backticks from them.
        text = Regex.Replace(text, @"(?:`[A-Za-z\-]){3,}", m => m.Value.Replace("`", ""));

        // Rewrite PS5 idiom: [array]::Reverse($var = $expr)
        // PS7 can't parse assignment inside method args. Split into two statements.
        // Use balanced-paren matching since the expression may contain nested parens like .ToCharArray()
        text = RewriteArrayReverse(text);

        // Rewrite IsInRole(Administrator) checks to always return $true
        text = Regex.Replace(text,
            @"(?i)\[Security\.Principal\.WindowsPrincipal\]\s*\[Security\.Principal\.WindowsIdentity\]::GetCurrent\(\)",
            "([PSCustomObject]@{})");
        text = Regex.Replace(text,
            @"(?i)\.IsInRole\s*\(\s*\[Security\.Principal\.WindowsBuiltInRole\]::Administrator\s*\)",
            "");

        return text;
    }

    /// <summary>
    /// Rewrite [array]::Reverse($var = $expr) into two statements.
    /// Handles nested parentheses (e.g. $r.ToCharArray()) via balanced-paren counting.
    /// </summary>
    private static string RewriteArrayReverse(string text)
    {
        const string marker = "[array]::Reverse(";
        var sb = new System.Text.StringBuilder(text.Length);
        int pos = 0;

        while (pos < text.Length)
        {
            int idx = text.IndexOf(marker, pos, StringComparison.OrdinalIgnoreCase);
            if (idx < 0)
            {
                sb.Append(text, pos, text.Length - pos);
                break;
            }

            sb.Append(text, pos, idx - pos);
            int afterOpen = idx + marker.Length;

            // Check if this is the $var = ... pattern
            var assignMatch = Regex.Match(text.Substring(afterOpen), @"^(\s*\$\w+)\s*=\s*");
            if (!assignMatch.Success)
            {
                sb.Append(marker);
                pos = afterOpen;
                continue;
            }

            string varName = assignMatch.Groups[1].Value.Trim();
            int exprStart = afterOpen + assignMatch.Length;

            // Find matching close paren with balanced counting (depth=1 for the Reverse open paren)
            int depth = 1;
            int i = exprStart;
            while (i < text.Length && depth > 0)
            {
                if (text[i] == '(') depth++;
                else if (text[i] == ')') depth--;
                i++;
            }

            if (depth != 0)
            {
                // Unbalanced — leave unchanged
                sb.Append(marker);
                pos = afterOpen;
                continue;
            }

            // i now points just past the matching ')'
            string expr = text.Substring(exprStart, i - 1 - exprStart);
            sb.Append($"{varName} = {expr}; [array]::Reverse({varName})");
            pos = i;
        }

        return sb.ToString();
    }

    /// <summary>
    /// Builds PowerShell script that overrides ScriptBlock.Invoke() and .InvokeReturnAsIs()
    /// via ETS (Extended Type System). This is the primary fast-path interception for
    /// $sb.Invoke() patterns. The & operator goes through a different engine path and is
    /// caught by the ScriptBlockLogger (EventListener fallback).
    /// </summary>
    private static string BuildScriptBlockInterceptScript()
    {
        return @"
# Re-entrancy guard for ScriptBlock.Invoke() interception
# Prevents infinite loop: ETS fires -> Process-CapturedLayer -> [scriptblock]::Create().Invoke() -> ETS fires again
$script:SBInvokeGuard = $false

# Override ScriptBlock.Invoke() via Extended Type System
# When malware calls $sb.Invoke(), this fires INSTEAD of the real .Invoke()
# We log the content then use the dot-source operator to execute, which does NOT
# go through ETS and avoids infinite recursion.
Update-TypeData -TypeName 'System.Management.Automation.ScriptBlock' `
    -MemberType ScriptMethod -MemberName 'Invoke' -Value {
    if (-not $script:SBInvokeGuard) {
        $text = $this.ToString()
        if ($text.Length -gt 20 -and
            $text -notmatch 'Process-CapturedLayer|Write-Layer|script:LayerCount|script:SeenHashes') {
            $script:SBInvokeGuard = $true
            try {
                Process-CapturedLayer -Content $text -Description ""ScriptBlock.Invoke() intercepted""
            } finally {
                $script:SBInvokeGuard = $false
            }
        }
    }
    # Execute via dot-source operator (bypasses ETS, no recursion)
    . $this @args
} -Force -ErrorAction SilentlyContinue

# Same for InvokeReturnAsIs (used internally by some PS patterns)
Update-TypeData -TypeName 'System.Management.Automation.ScriptBlock' `
    -MemberType ScriptMethod -MemberName 'InvokeReturnAsIs' -Value {
    if (-not $script:SBInvokeGuard) {
        $text = $this.ToString()
        if ($text.Length -gt 20 -and
            $text -notmatch 'Process-CapturedLayer|Write-Layer|script:LayerCount|script:SeenHashes') {
            $script:SBInvokeGuard = $true
            try {
                Process-CapturedLayer -Content $text -Description ""ScriptBlock.InvokeReturnAsIs() intercepted""
            } finally {
                $script:SBInvokeGuard = $false
            }
        }
    }
    . $this @args
} -Force -ErrorAction SilentlyContinue
";
    }

    /// <summary>
    /// Process script blocks captured by the EventListener fallback.
    /// These are blocks that bypassed ISS proxies and ETS overrides (e.g. & $sb).
    /// Only writes layers for content not already captured by other hooks.
    /// </summary>
    private void ProcessCapturedScriptBlocks(ScriptBlockLogger logger, string originalScript)
    {
        var captured = logger.GetCapturedBlocks();
        if (captured.Length == 0) return;

        // Normalize original script for comparison
        string normalizedOriginal = originalScript.Trim();

        // Check if primary hooks already captured layers — if so, be more selective
        int existingLayers = LayerWriter.GetLayerCount(_outputDir);

        // Collect existing layer content for deduplication
        var existingContent = new HashSet<string>();
        if (existingLayers > 0)
        {
            foreach (var f in Directory.GetFiles(_outputDir, "layer_*.txt"))
            {
                try
                {
                    var lines = File.ReadAllLines(f);
                    if (lines.Length > 1)
                    {
                        string body = string.Join("\n", lines.Skip(1)).Trim();
                        if (body.Length > 30)
                            existingContent.Add(body);
                    }
                }
                catch { }
            }
        }

        int written = 0;
        foreach (var block in captured)
        {
            if (string.IsNullOrWhiteSpace(block)) continue;
            string trimmed = block.Trim();

            // Skip the original script itself (exact or trimmed start match)
            if (trimmed == normalizedOriginal) continue;
            if (normalizedOriginal.StartsWith(trimmed)) continue;

            // Skip very short blocks (noise from PS engine internals)
            if (trimmed.Length < 30) continue;

            // Skip blocks that look like file paths (module discovery noise)
            if (trimmed.StartsWith("/") || trimmed.StartsWith("C:\\") ||
                trimmed.EndsWith(".psd1") || trimmed.EndsWith(".psm1") ||
                trimmed.EndsWith(".dll")) continue;

            // Skip blocks that look like PS engine boilerplate
            if (trimmed.StartsWith("{", StringComparison.Ordinal) &&
                trimmed.Contains("param(") && trimmed.Length < 200) continue;

            // Skip PS response object toString (captured IEX of our stub response)
            if (trimmed.StartsWith("@{StatusCode=") || trimmed.Contains("RawContent=; Headers="))
                continue;

            // Skip if content already exists in a prior layer (dedup against primary hooks)
            if (existingContent.Contains(trimmed)) continue;
            // Also check if any existing layer content is a substring or vice versa
            bool isDuplicate = false;
            foreach (var existing in existingContent)
            {
                if (existing.Contains(trimmed) || trimmed.Contains(existing))
                {
                    isDuplicate = true;
                    break;
                }
            }
            if (isDuplicate) continue;

            // If primary hooks already captured layers, only add blocks that look
            // like deobfuscated payloads (contain execution-relevant content)
            if (existingLayers > 0)
            {
                bool looksInteresting = Regex.IsMatch(trimmed,
                    @"(?i)Invoke-(?!Expression\b)|Start-Process|DownloadString|DownloadFile|DownloadData|FromBase64|Net\.WebClient|Add-Type|cmd\s+/c|IEX\b|Set-Content|Out-File|New-Object|WebRequest|schtasks|reg\s+add|certutil|bitsadmin|\$env:|http[s]?://");
                if (!looksInteresting) continue;
            }

            // Write as a fallback layer
            LayerWriter.WriteLayer(
                $"ScriptBlock captured (engine-level)",
                content: trimmed,
                source: "scriptblock",
                outDir: _outputDir);
            written++;
            existingContent.Add(trimmed);

            if (written >= 10) break; // Safety cap
        }

        if (_verbose && written > 0)
            Console.Error.WriteLine($"ScriptBlockLogger: {written} additional block(s) captured as layers");
    }

    private void CollectFileDrops(string fakeRoot, HashSet<string> preExistingFiles)
    {
        if (!Directory.Exists(fakeRoot)) return;

        foreach (var f in Directory.EnumerateFiles(fakeRoot, "*", SearchOption.AllDirectories))
        {
            // Skip files that existed before execution (fakeRoot setup files)
            if (preExistingFiles.Contains(f)) continue;

            var fi = new FileInfo(f);
            if (fi.Length == 0) continue;

            string relativePath = f.Substring(fakeRoot.Length).TrimStart(Path.DirectorySeparatorChar);
            byte[] fileBytes = File.ReadAllBytes(f);

            // Binary detection via null-byte heuristic
            bool isBinary = false;
            int checkLen = Math.Min(fileBytes.Length, 8192);
            for (int i = 0; i < checkLen; i++)
            {
                if (fileBytes[i] == 0) { isBinary = true; break; }
            }

            if (isBinary)
                LayerWriter.WriteLayer($"File drop captured: {relativePath}", binaryContent: fileBytes, source: "filedrop", outDir: _outputDir);
            else
            {
                string textContent = System.Text.Encoding.UTF8.GetString(fileBytes);
                LayerWriter.WriteLayer($"File drop captured: {relativePath}", content: textContent, source: "filedrop", outDir: _outputDir);
            }
        }
    }

    private static bool IsRundll32JScript(string content)
    {
        return Regex.IsMatch(content, @"(?i)^rundll32\s+javascript:", RegexOptions.Multiline);
    }

    private static bool IsRawPsCmdLine(string content, out string? args)
    {
        args = null;
        var m = Regex.Match(content, @"(?i)^""?[A-Z]:\\[^""]*\\powershell(?:\.exe)?""?\s+(.+)$");
        if (m.Success) { args = m.Groups[1].Value; return true; }
        m = Regex.Match(content, @"(?i)^powershell(?:\.exe)?\s+(.+)$");
        if (m.Success) { args = m.Groups[1].Value; return true; }
        return false;
    }

    /// <summary>
    /// Parse a raw PowerShell command line and decode any -enc/-EncodedCommand base64 argument.
    /// </summary>
    private static void DecodeEncodedCommandFromCmdLine(string cmdLine, string outDir)
    {
        var m = Regex.Match(cmdLine, @"(?i)-e(?:nc(?:odedcommand)?)?\s+([A-Za-z0-9+/=]{20,})");
        if (!m.Success) return;

        try
        {
            byte[] bytes = Convert.FromBase64String(m.Groups[1].Value);
            string decoded = System.Text.Encoding.Unicode.GetString(bytes);
            if (decoded.Length > 0)
                LayerWriter.WriteLayer("Decoded -EncodedCommand from extracted command",
                    content: decoded, source: "jscript", outDir: outDir);
        }
        catch { }
    }

    private static bool IsJScript(string text)
    {
        int jsIndicators = 0;
        if (Regex.IsMatch(text, @"(?m)^\s*var\s+\w+\s*=")) jsIndicators++;
        if (Regex.IsMatch(text, @"ActiveXObject|WScript\.")) jsIndicators++;
        if (Regex.IsMatch(text, @"new\s+ActiveXObject")) jsIndicators++;
        if (Regex.IsMatch(text, @"shell\.Run\s*\(")) jsIndicators++;
        if (Regex.IsMatch(text, @"function\s+_0x[0-9a-f]+\s*\(")) jsIndicators += 2;
        if (Regex.IsMatch(text, @"while\s*\(\s*!!\s*\[\s*\]\s*\)")) jsIndicators++;

        int psIndicators = 0;
        if (Regex.IsMatch(text, @"(?m)^\s*(?:param|function|if|foreach|while)\s*[\(\{]")) psIndicators++;
        if (Regex.IsMatch(text, @"\$\w+\s*=")) psIndicators++;
        if (Regex.IsMatch(text, @"Invoke-|Add-Type|Get-")) psIndicators++;

        return jsIndicators >= 2 && jsIndicators > psIndicators;
    }

    private void RunJScriptExtraction(string jsContent)
    {
        LayerWriter.WriteLayer("JScript/VBScript wrapper (saved for external analysis)", content: jsContent, source: "jscript", outDir: _outputDir);

        // Extract shell.Run powershell commands
        // Handle both shell.Run("...") and Shell").Run("...") patterns (COM/ActiveXObject)
        var runMatches = Regex.Matches(jsContent, @"(?i)(?:shell[""')]*\s*[\.\)]+\s*)?Run\s*\(\s*['""]([^'""]*powershell[^'""]*)['""]", RegexOptions.Singleline);
        foreach (Match rm in runMatches)
        {
            string psCmd = rm.Groups[1].Value
                .Replace("\\n", "\n").Replace("\\\"", "\"").Replace("\\'", "'").Replace("\\\\", "\\");
            LayerWriter.WriteLayer("Extracted PowerShell command from JScript shell.Run", content: psCmd, source: "jscript", outDir: _outputDir);

            // Decode -enc/-EncodedCommand if present in the extracted command
            DecodeEncodedCommandFromCmdLine(psCmd, _outputDir);
        }

        // Extract concatenated PowerShell strings
        var concatMatches = Regex.Matches(jsContent, @"(?:var\s+\w+\s*=\s*)?(?:'[^']*'|""[^""]*"")\s*(?:\+\s*(?:'[^']*'|""[^""]*"")\s*){3,}", RegexOptions.Singleline);
        foreach (Match cm in concatMatches)
        {
            var parts = Regex.Matches(cm.Value, @"'([^']*)'|""([^""]*)""");
            var assembled = new System.Text.StringBuilder();
            foreach (Match p in parts)
            {
                string val = p.Groups[1].Success ? p.Groups[1].Value : p.Groups[2].Value;
                val = val.Replace("\\n", "\n").Replace("\\\"", "\"").Replace("\\'", "'").Replace("\\\\", "\\");
                assembled.Append(val);
            }
            string result = assembled.ToString();
            if (result.Length > 20 && Regex.IsMatch(result, @"(?i)\$\w|Invoke-|DownloadString|FromBase64|Start-Process|Add-MpPreference|WebClient"))
            {
                LayerWriter.WriteLayer("Extracted PowerShell payload from JScript string concatenation", content: result, source: "jscript", outDir: _outputDir);
                AstAnalyzer.Analyze(result, _outputDir);
                RunInConstrainedRunspace(result);
            }
        }

        // Extract base64 from JScript
        var b64Matches = Regex.Matches(jsContent, @"[""']([A-Za-z0-9+/]{20,}=*)['""]");
        foreach (Match bm in b64Matches)
        {
            try
            {
                byte[] bytes = Convert.FromBase64String(bm.Groups[1].Value);
                string decoded = System.Text.Encoding.UTF8.GetString(bytes);
                if (decoded.Length >= 4 && Regex.IsMatch(decoded, @"[\x20-\x7E]{4}"))
                    LayerWriter.WriteLayer("Decoded base64 from JScript wrapper", content: decoded, source: "jscript", outDir: _outputDir);
            }
            catch { }
        }
    }
}
