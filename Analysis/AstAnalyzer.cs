using System;
using System.Linq;
using System.Management.Automation.Language;
using System.Text;
using System.Text.RegularExpressions;

namespace PsDecode.Analysis;

/// <summary>
/// Pre-execution AST analysis. Extracts base64, -EncodedCommand, hex strings,
/// [char] sequences, and format expressions from script text before running it.
/// </summary>
public static class AstAnalyzer
{
    public static void Analyze(string scriptText, string outDir)
    {
        Token[]? tokens = null;
        ParseError[]? errors = null;

        var ast = Parser.ParseInput(scriptText, out tokens, out errors);

        // --- Regex fallback: URLs, base64, [char] sequences ---
        if ((errors != null && errors.Length > 0) || ast == null)
        {
            if (errors != null && errors.Length > 0)
                Console.Error.WriteLine($"AST: {errors.Length} parse error(s) — using regex fallback");

            ExtractUrlsRegex(scriptText, outDir);
            ExtractBase64Regex(scriptText, outDir);
            ExtractCharJoinSequences(scriptText, outDir);
            ExtractCharSequences(scriptText, outDir);
        }

        // --- Always: hex-encoded strings ---
        ExtractHexStrings(scriptText, outDir);

        // --- Detect [Reflection.Assembly]::Load(byte[]) patterns ---
        ExtractAssemblyLoadBytes(scriptText, outDir);

        // --- Detect reflection-based shellcode runner patterns ---
        DetectReflectionShellcode(scriptText, outDir);

        // --- Resolve [char]::ConvertFromUtf32(N) sequences ---
        ExtractConvertFromUtf32(scriptText, outDir);

        // --- Resolve -split + [char] pipelines ---
        ExtractSplitCharPipelines(scriptText, outDir);

        // --- Resolve environment variable slicing ($env:COMSPEC[4,15,25]) ---
        ExtractEnvVarSlicing(scriptText, outDir);

        // --- Detect XOR/ROT-N decode patterns ---
        ExtractXorRotPatterns(scriptText, outDir);

        // --- Detect %base64% markers (Brazilian malware family) ---
        ExtractBase64Markers(scriptText, outDir);

        // --- Detect reversed string literals ---
        ExtractReversedStrings(scriptText, outDir);

        if (ast == null) return;

        // --- Extract embedded base64 from string constants ---
        ExtractBase64FromAst(ast, outDir);

        // --- Find -EncodedCommand in commands ---
        ExtractEncodedCommands(ast, outDir);

        // --- Detect execution sinks for diagnostics ---
        DetectExecutionSinks(ast);

        // --- Evaluate constant format expressions ---
        ExtractFormatExpressions(ast, outDir);
    }

    private static void ExtractUrlsRegex(string text, string outDir)
    {
        foreach (Match m in Regex.Matches(text, @"https?://[^\s""'<>\)]+"))
        {
            string url = m.Value.TrimEnd(',', ';', ')');
            if (url.Length >= 10)
                LayerWriter.WriteLayer("Regex: URL extracted from unparseable script", content: url, source: "regex", outDir: outDir);
        }
    }

    private static void ExtractBase64Regex(string text, string outDir)
    {
        foreach (Match m in Regex.Matches(text, @"(?<=(['""\(,\s]))([A-Za-z0-9+/]{20,}=*)(?=['""\)\s,;])"))
        {
            try
            {
                byte[] bytes = Convert.FromBase64String(m.Groups[2].Value);
                if (bytes.Length > 4)
                {
                    int printable = bytes.Count(b => b >= 0x20 && b <= 0x7E);
                    if (printable >= bytes.Length * 0.7)
                    {
                        string decoded = Encoding.UTF8.GetString(bytes);
                        LayerWriter.WriteLayer(
                            $"Regex: decoded base64 ({m.Groups[2].Value.Length} chars)",
                            content: decoded, source: "regex", outDir: outDir);
                    }
                }
            }
            catch { }
        }
    }

    private static void ExtractCharJoinSequences(string text, string outDir)
    {
        // Hex format: -join([char]0xNN, ...)
        var pattern1 = Regex.Matches(text, @"-join\s*\(\s*(?:\[char\]\s*0x[0-9A-Fa-f]+[\s,]*)+\)");
        var matches = pattern1.Count > 0
            ? pattern1
            : Regex.Matches(text, @"\(\s*-join\s*\(\s*(?:\[char\]\s*0x[0-9A-Fa-f]+[\s,]*)+\)\s*\)");

        foreach (Match m in matches)
        {
            try
            {
                string resolved = ResolveCharExpression(m.Value);
                if (resolved.Length >= 3)
                    LayerWriter.WriteLayer("Regex: resolved [char] join sequence", content: resolved, source: "regex", outDir: outDir);
            }
            catch { }
        }

        // Decimal format: -join([char]65, [char]66, ...)
        foreach (Match m in Regex.Matches(text, @"-join\s*\(\s*(?:\[char\]\s*\d{1,3}[\s,]*)+\)"))
        {
            try
            {
                string resolved = ResolveCharDecimalExpression(m.Value);
                if (resolved.Length >= 3)
                    LayerWriter.WriteLayer("Regex: resolved [char] decimal join sequence", content: resolved, source: "regex", outDir: outDir);
            }
            catch { }
        }
    }

    private static void ExtractCharSequences(string text, string outDir)
    {
        // Hex format: [char]0xNN
        foreach (Match m in Regex.Matches(text, @"\(\s*(?:\[char\]\s*0x[0-9A-Fa-f]+[\s,]+){4,}\[char\]\s*0x[0-9A-Fa-f]+\s*\)"))
        {
            try
            {
                string resolved = ResolveCharExpression(m.Value);
                if (resolved.Length >= 3)
                    LayerWriter.WriteLayer("Regex: resolved [char] hex sequence", content: resolved, source: "regex", outDir: outDir);
            }
            catch { }
        }

        // Decimal format: [char]65 or [char](65)
        foreach (Match m in Regex.Matches(text, @"(?:\[char\]\s*\(?\s*\d{1,3}\s*\)?\s*\+?\s*){4,}"))
        {
            try
            {
                string resolved = ResolveCharDecimalExpression(m.Value);
                if (resolved.Length >= 3)
                    LayerWriter.WriteLayer("Regex: resolved [char] decimal sequence", content: resolved, source: "regex", outDir: outDir);
            }
            catch { }
        }
    }

    private static string ResolveCharExpression(string expr)
    {
        // Extract hex values and convert to chars
        var sb = new StringBuilder();
        foreach (Match hm in Regex.Matches(expr, @"0x([0-9A-Fa-f]+)"))
        {
            int val = Convert.ToInt32(hm.Groups[1].Value, 16);
            if (val >= 0 && val <= 0xFFFF)
                sb.Append((char)val);
        }
        return sb.ToString();
    }

    private static string ResolveCharDecimalExpression(string expr)
    {
        var sb = new StringBuilder();
        foreach (Match dm in Regex.Matches(expr, @"\[char\]\s*\(?\s*(\d{1,3})\s*\)?"))
        {
            if (int.TryParse(dm.Groups[1].Value, out int val) && val >= 0 && val <= 0xFFFF)
                sb.Append((char)val);
        }
        return sb.ToString();
    }

    private static void ExtractHexStrings(string text, string outDir)
    {
        foreach (Match m in Regex.Matches(text, @"(?<=['""\(])([0-9A-Fa-f]{80,})(?=['""\)\s])"))
        {
            try
            {
                string hexStr = m.Groups[1].Value;
                byte[] bytes = new byte[hexStr.Length / 2];
                for (int i = 0; i < bytes.Length; i++)
                    bytes[i] = Convert.ToByte(hexStr.Substring(i * 2, 2), 16);

                int printable = bytes.Count(b => b >= 0x20 && b <= 0x7E || b == 0x0A || b == 0x0D);
                if (printable >= bytes.Length * 0.7)
                {
                    string decoded = Encoding.UTF8.GetString(bytes);
                    LayerWriter.WriteLayer(
                        $"AST: decoded hex string ({bytes.Length} bytes)",
                        content: decoded, source: "ast", outDir: outDir);
                }
                else
                {
                    LayerWriter.WriteLayer(
                        $"AST: extracted hex-encoded binary ({bytes.Length} bytes)",
                        binaryContent: bytes, source: "ast", outDir: outDir);
                }
            }
            catch { }
        }
    }

    /// <summary>
    /// Checks if a decoded base64 string is trivially uninteresting (single PS keywords,
    /// short enum values, etc.) and should not be emitted as a layer.
    /// </summary>
    private static bool IsTrivialDecode(string decoded)
    {
        string trimmed = decoded.Trim();

        // Too short to be meaningful (single words, fragments)
        if (trimmed.Length < 8) return true;

        // Single-word PS preference values, enum names, user agent fragments, etc.
        string[] trivialValues = {
            "SilentlyContinue", "Continue", "Stop", "Inquire", "Ignore",
            "Bypass", "Unrestricted", "RemoteSigned", "AllSigned", "Restricted",
            "Hidden", "Normal", "Minimized", "Maximized",
            "LocalApplicationData", "ApplicationData", "CommonApplicationData",
            "DesktopDirectory", "MyDocuments", "ProgramFiles",
            "UTF8", "Unicode", "ASCII", "Default",
        };
        foreach (var tv in trivialValues)
        {
            if (trimmed.Equals(tv, StringComparison.OrdinalIgnoreCase)) return true;
        }

        // Single word with no spaces, dots, slashes, or special chars — likely a bare token
        if (!trimmed.Contains(' ') && !trimmed.Contains('/') && !trimmed.Contains('\\') &&
            !trimmed.Contains('.') && !trimmed.Contains(':') && !trimmed.Contains('$') &&
            !trimmed.Contains('(') && !trimmed.Contains('{') && !trimmed.Contains('|') &&
            !trimmed.Contains(';') && trimmed.Length < 30)
        {
            return true;
        }

        // User-agent fragments (Mozilla/X.X without full URL)
        if (trimmed.StartsWith("Mozilla/", StringComparison.OrdinalIgnoreCase) && trimmed.Length < 20)
            return true;

        return false;
    }

    /// <summary>
    /// Checks if a decoded string is itself base64 and recursively decodes it.
    /// Returns the final decoded string and total depth.
    /// </summary>
    private static string RecursiveBase64Decode(string text, int maxDepth = 3)
    {
        string current = text;
        for (int depth = 0; depth < maxDepth; depth++)
        {
            string clean = Regex.Replace(current.Trim(), @"[\r\n\s]", "");
            if (clean.Length < 8) break;
            if (!Regex.IsMatch(clean, @"^[A-Za-z0-9+/]+=*$")) break;

            try
            {
                byte[] bytes = Convert.FromBase64String(clean);
                if (bytes.Length <= 2) break;

                int printable = bytes.Count(b => b >= 0x20 && b <= 0x7E);
                if (printable < bytes.Length * 0.7) break;

                string decoded = Encoding.UTF8.GetString(bytes);
                if (string.IsNullOrWhiteSpace(decoded)) break;
                current = decoded;
            }
            catch { break; }
        }
        return current;
    }

    private static void ExtractBase64FromAst(Ast ast, string outDir)
    {
        var stringExprs = ast.FindAll(node => node is StringConstantExpressionAst, true);

        foreach (var node in stringExprs)
        {
            var sexpr = (StringConstantExpressionAst)node;
            string? val = sexpr.Value;
            if (val == null || val.Length < 16) continue;

            if (!Regex.IsMatch(val, @"^[A-Za-z0-9+/\r\n]+=*$")) continue;

            string clean = Regex.Replace(val, @"[\r\n\s]", "");
            try
            {
                byte[] bytes = Convert.FromBase64String(clean);
                if (bytes.Length <= 4) continue;

                // PE header check
                if (bytes[0] == 0x4D && bytes[1] == 0x5A)
                {
                    LayerWriter.WriteLayer(
                        $"AST: extracted PE payload from base64 at line {sexpr.Extent.StartLineNumber}",
                        binaryContent: bytes, source: "ast", outDir: outDir);
                    continue;
                }

                // Detect UTF-16LE encoding
                bool isUtf16LE = false;
                if (bytes.Length >= 4 && bytes.Length % 2 == 0)
                {
                    int nullCount = 0;
                    int checkLen = Math.Min(bytes.Length, 20);
                    for (int i = 1; i < checkLen; i += 2)
                        if (bytes[i] == 0) nullCount++;
                    if (nullCount >= checkLen / 4) isUtf16LE = true;
                }

                string decoded = isUtf16LE
                    ? Encoding.Unicode.GetString(bytes)
                    : Encoding.UTF8.GetString(bytes);

                if (!string.IsNullOrWhiteSpace(decoded) && decoded.Length >= 4)
                {
                    int printable = decoded.Count(c => c >= 0x20 && c <= 0x7E);
                    if (printable < decoded.Length * 0.7) continue;

                    // Recursively decode if the result is itself base64
                    string finalDecoded = RecursiveBase64Decode(decoded);
                    if (finalDecoded != decoded)
                    {
                        // Skip trivially meaningless final decodes
                        if (!IsTrivialDecode(finalDecoded))
                        {
                            LayerWriter.WriteLayer(
                                $"AST: decoded nested base64 from line {sexpr.Extent.StartLineNumber} (recursive)",
                                content: finalDecoded, source: "ast", outDir: outDir);
                        }
                        // Don't emit the intermediate base64 form - it's noise
                        continue;
                    }

                    // Skip trivially meaningless decodes
                    if (IsTrivialDecode(decoded)) continue;

                    LayerWriter.WriteLayer(
                        $"AST: decoded base64 from StringConstantExpression at line {sexpr.Extent.StartLineNumber}",
                        content: decoded, source: "ast", outDir: outDir);
                }
            }
            catch { }
        }
    }

    private static void ExtractEncodedCommands(Ast ast, string outDir)
    {
        var commands = ast.FindAll(node => node is CommandAst, true);

        foreach (var node in commands)
        {
            var cmd = (CommandAst)node;
            var elements = cmd.CommandElements;
            if (elements == null || elements.Count < 2) continue;

            string cmdName = elements[0].ToString().ToLowerInvariant();
            if (!Regex.IsMatch(cmdName, @"powershell|pwsh")) continue;

            for (int i = 1; i < elements.Count; i++)
            {
                string arg = elements[i].ToString();
                if (Regex.IsMatch(arg, @"(?i)^-e(nc(odedcommand)?)?$") && i + 1 < elements.Count)
                {
                    string b64 = elements[i + 1].ToString();
                    try
                    {
                        byte[] bytes = Convert.FromBase64String(b64);
                        string decoded = Encoding.Unicode.GetString(bytes);
                        LayerWriter.WriteLayer(
                            $"AST: decoded -EncodedCommand at line {cmd.Extent.StartLineNumber}",
                            content: decoded, source: "ast", outDir: outDir);
                    }
                    catch { }
                }
            }
        }
    }

    private static void DetectExecutionSinks(Ast ast)
    {
        string[] sinkNames = {
            "Invoke-Expression", "IEX", "Invoke-Command", "Start-Process",
            "Invoke-Item", "Invoke-WmiMethod", "Invoke-CimMethod"
        };

        var commands = ast.FindAll(node => node is CommandAst, true);
        foreach (var node in commands)
        {
            var cmd = (CommandAst)node;
            string cmdName = cmd.CommandElements[0].ToString();
            if (sinkNames.Contains(cmdName) || cmdName.EndsWith("\\Invoke-Expression"))
                Console.Error.WriteLine($"AST: execution sink '{cmdName}' at line {cmd.Extent.StartLineNumber}");
        }
    }

    private static void ExtractFormatExpressions(Ast ast, string outDir)
    {
        var binaryExprs = ast.FindAll(
            node => node is BinaryExpressionAst be && be.Operator == TokenKind.Format, true);

        foreach (var node in binaryExprs)
        {
            var fmtExpr = (BinaryExpressionAst)node;
            try
            {
                // Try to evaluate the format expression statically
                string text = fmtExpr.Extent.Text;
                // Simple evaluation: extract the format string and arguments
                // This is a best-effort approach; complex expressions may fail
                if (!string.IsNullOrWhiteSpace(text) && text.Length >= 3)
                {
                    LayerWriter.WriteLayer(
                        $"AST: resolved format expression at line {fmtExpr.Extent.StartLineNumber}: {text}",
                        content: text, source: "ast", outDir: outDir);
                }
            }
            catch { }
        }
    }

    /// <summary>
    /// Detect [Reflection.Assembly]::Load([byte[]]@(...)) patterns and extract the byte array.
    /// This catches reflective assembly loading even when the bytes form an invalid assembly.
    /// </summary>
    private static void ExtractAssemblyLoadBytes(string scriptText, string outDir)
    {
        // Match [Reflection.Assembly]::Load([byte[]]@(77,90,...))
        var match = Regex.Match(scriptText,
            @"(?i)\[(?:System\.)?Reflection\.Assembly\]::Load\w*\s*\(\s*\[byte\[\]\]\s*@\s*\(([^)]+)\)\s*\)");
        if (!match.Success) return;

        try
        {
            string byteCsv = match.Groups[1].Value;
            var parts = byteCsv.Split(',');
            var bytes = new byte[parts.Length];
            for (int i = 0; i < parts.Length; i++)
            {
                string p = parts[i].Trim();
                bytes[i] = p.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
                    ? Convert.ToByte(p, 16)
                    : byte.Parse(p);
            }

            if (bytes.Length >= 2)
            {
                bool isPE = bytes[0] == 0x4D && bytes[1] == 0x5A;
                string desc = isPE
                    ? $"AST: [Reflection.Assembly]::Load PE payload ({bytes.Length} bytes)"
                    : $"AST: [Reflection.Assembly]::Load byte array ({bytes.Length} bytes)";

                LayerWriter.WriteLayer(desc, binaryContent: bytes, source: "ast", outDir: outDir);
            }
        }
        catch { }
    }

    /// <summary>
    /// Resolve [char]::ConvertFromUtf32(N) sequences.
    /// Malware uses this to avoid [char]N detection: [char]::ConvertFromUtf32(72)+[char]::ConvertFromUtf32(101)...
    /// </summary>
    private static void ExtractConvertFromUtf32(string text, string outDir)
    {
        // Match sequences of [char]::ConvertFromUtf32(N) joined by + or concatenated
        var pattern = @"(?:\[char\]::ConvertFromUtf32\s*\(\s*(\d+)\s*\)\s*\+?\s*){3,}";
        foreach (Match m in Regex.Matches(text, pattern, RegexOptions.IgnoreCase))
        {
            try
            {
                var sb = new StringBuilder();
                foreach (Match cm in Regex.Matches(m.Value, @"ConvertFromUtf32\s*\(\s*(\d+)\s*\)", RegexOptions.IgnoreCase))
                {
                    if (int.TryParse(cm.Groups[1].Value, out int codePoint) && codePoint >= 0 && codePoint <= 0x10FFFF)
                        sb.Append(char.ConvertFromUtf32(codePoint));
                }
                if (sb.Length >= 3)
                    LayerWriter.WriteLayer("AST: resolved [char]::ConvertFromUtf32 sequence", content: sb.ToString(), source: "ast", outDir: outDir);
            }
            catch { }
        }
    }

    /// <summary>
    /// Resolve -split + [char] pipeline patterns.
    /// Common pattern: '72 101 108 108 111' -split ' ' | ForEach-Object { [char][int]$_ }
    /// Also handles: (72,101,108,108,111) | %{[char]$_}
    /// </summary>
    private static void ExtractSplitCharPipelines(string text, string outDir)
    {
        // Pattern 1: 'N N N N' -split ' ' | ForEach/% { [char][int]$_ }
        var splitPattern = @"['""](\d{1,3}(?:\s+\d{1,3}){3,})['""][\s]*-split[\s]*['""]\s+['""][\s]*\|[\s]*(?:ForEach-Object|ForEach|%)\s*\{[^}]*\[char\]";
        foreach (Match m in Regex.Matches(text, splitPattern, RegexOptions.IgnoreCase))
        {
            try
            {
                var sb = new StringBuilder();
                foreach (var part in m.Groups[1].Value.Split(' ', StringSplitOptions.RemoveEmptyEntries))
                {
                    if (int.TryParse(part.Trim(), out int val) && val >= 0 && val <= 0xFFFF)
                        sb.Append((char)val);
                }
                if (sb.Length >= 3)
                    LayerWriter.WriteLayer("AST: resolved -split [char] pipeline", content: sb.ToString(), source: "ast", outDir: outDir);
            }
            catch { }
        }

        // Pattern 2: (N,N,N,N) | %{[char]$_} or @(N,N,N) | ForEach-Object {[char]$_}
        var arrayPattern = @"@?\(\s*(\d{1,3}(?:\s*,\s*\d{1,3}){3,})\s*\)\s*\|\s*(?:ForEach-Object|ForEach|%)\s*\{[^}]*\[char\]";
        foreach (Match m in Regex.Matches(text, arrayPattern, RegexOptions.IgnoreCase))
        {
            try
            {
                var sb = new StringBuilder();
                foreach (var part in m.Groups[1].Value.Split(','))
                {
                    if (int.TryParse(part.Trim(), out int val) && val >= 0 && val <= 0xFFFF)
                        sb.Append((char)val);
                }
                if (sb.Length >= 3)
                    LayerWriter.WriteLayer("AST: resolved array [char] pipeline", content: sb.ToString(), source: "ast", outDir: outDir);
            }
            catch { }
        }
    }

    /// <summary>
    /// Detect environment variable slicing used for obfuscation.
    /// Example: $env:COMSPEC[4,15,25] -join '' resolves to 'iex' (letters from 'C:\Windows\system32\cmd.exe')
    /// This is a common Invoke-Obfuscation technique.
    /// </summary>
    private static void ExtractEnvVarSlicing(string text, string outDir)
    {
        // Match $env:VARNAME[N,N,N,...] patterns
        var pattern = @"\$env:(\w+)\[(\d+(?:\s*,\s*\d+)+)\]";
        foreach (Match m in Regex.Matches(text, pattern, RegexOptions.IgnoreCase))
        {
            try
            {
                string varName = m.Groups[1].Value;
                string indexList = m.Groups[2].Value;

                // Resolve known env vars
                string? envValue = varName.ToUpperInvariant() switch
                {
                    "COMSPEC" or "COMSPEC" => @"C:\Windows\system32\cmd.exe",
                    "SYSTEMROOT" or "WINDIR" => @"C:\Windows",
                    "TEMP" or "TMP" => @"C:\Users\user\AppData\Local\Temp",
                    "APPDATA" => @"C:\Users\user\AppData\Roaming",
                    "LOCALAPPDATA" => @"C:\Users\user\AppData\Local",
                    "USERPROFILE" or "HOMEPATH" => @"C:\Users\user",
                    "PROGRAMFILES" => @"C:\Program Files",
                    "PROGRAMDATA" or "ALLUSERSPROFILE" => @"C:\ProgramData",
                    "PUBLIC" => @"C:\Users\Public",
                    "PATH" => @"C:\Windows\system32;C:\Windows;C:\Windows\System32\Wbem;C:\Windows\System32\WindowsPowerShell\v1.0\",
                    "PATHEXT" => ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC;.CPL",
                    "PSMODULEPATH" => @"C:\Users\user\Documents\WindowsPowerShell\Modules;C:\Program Files\WindowsPowerShell\Modules;C:\Windows\system32\WindowsPowerShell\v1.0\Modules",
                    _ => null
                };

                if (envValue == null) continue;

                var sb = new StringBuilder();
                foreach (var idx in indexList.Split(','))
                {
                    if (int.TryParse(idx.Trim(), out int i) && i >= 0 && i < envValue.Length)
                        sb.Append(envValue[i]);
                }
                if (sb.Length >= 2)
                    LayerWriter.WriteLayer($"AST: resolved $env:{varName} slicing", content: sb.ToString(), source: "ast", outDir: outDir);
            }
            catch { }
        }
    }

    /// <summary>
    /// Detect %base64% markers with encoded (and often reversed) URLs.
    /// Common in Brazilian banking malware (andrefelipe family).
    /// Pattern: '%base64%dHh0Lm9tcXM4OC9lb20ueG9idGFjLnNlbGlmLy86c3B0dGg='
    /// Decodes to reversed URL: 'txt.omqs88/eom.xobtac.selif//:sptth' -> 'https://files.catbox.moe/88sqmo.txt'
    /// </summary>
    private static void ExtractBase64Markers(string text, string outDir)
    {
        // Match %base64%<encoded-data> patterns
        foreach (Match m in Regex.Matches(text, @"%base64%([A-Za-z0-9+/=]{8,})"))
        {
            try
            {
                string b64 = m.Groups[1].Value;
                byte[] bytes = Convert.FromBase64String(b64);
                string decoded = Encoding.UTF8.GetString(bytes);
                if (string.IsNullOrWhiteSpace(decoded) || decoded.Length < 4) continue;

                // Check if it's a reversed URL
                string reversed = new string(decoded.Reverse().ToArray());
                if (Regex.IsMatch(reversed, @"^https?://"))
                {
                    LayerWriter.WriteLayer(
                        $"AST: decoded reversed URL from %base64% marker",
                        content: reversed, source: "ast", outDir: outDir);
                }
                else if (Regex.IsMatch(decoded, @"^https?://"))
                {
                    LayerWriter.WriteLayer(
                        $"AST: decoded URL from %base64% marker",
                        content: decoded, source: "ast", outDir: outDir);
                }
                else
                {
                    // Try reversed anyway — some may be partial paths
                    int printable = decoded.Count(c => c >= 0x20 && c <= 0x7E);
                    if (printable >= decoded.Length * 0.7)
                    {
                        // Check if reversed form looks more like a URL/path
                        if (Regex.IsMatch(reversed, @"[a-zA-Z]+\.[a-zA-Z]{2,}"))
                            LayerWriter.WriteLayer(
                                $"AST: decoded reversed string from %base64% marker",
                                content: reversed, source: "ast", outDir: outDir);
                        else
                            LayerWriter.WriteLayer(
                                $"AST: decoded string from %base64% marker",
                                content: decoded, source: "ast", outDir: outDir);
                    }
                }
            }
            catch { }
        }

        // Note: CJK char -replace patterns (e.g. -replace '是我','A') are handled at runtime
    }

    /// <summary>
    /// Detect string reversal patterns and decode them.
    /// Common patterns: [array]::Reverse(), -join(''), reversed string concatenation
    /// </summary>
    private static void ExtractReversedStrings(string text, string outDir)
    {
        // Match reversed URLs in string constants: 'moc.elpmaxe.www//:sptth'
        foreach (Match m in Regex.Matches(text, @"['""]([a-zA-Z0-9/.:\-_]{15,})['""]"))
        {
            string val = m.Groups[1].Value;
            string reversed = new string(val.Reverse().ToArray());
            if (Regex.IsMatch(reversed, @"^https?://[a-zA-Z0-9]") && !Regex.IsMatch(val, @"^https?://"))
            {
                LayerWriter.WriteLayer(
                    $"AST: decoded reversed URL literal",
                    content: reversed, source: "ast", outDir: outDir);
            }
        }
    }

    /// <summary>
    /// Detect XOR and ROT-N decode patterns in script text.
    /// Common patterns: [char]($_ -bxor KEY), [char]($_ + 13), [char]($_ - 13)
    /// These indicate runtime deobfuscation that the sandbox will handle, but we flag them for tagging.
    /// </summary>
    private static void ExtractXorRotPatterns(string text, string outDir)
    {
        // Detect XOR with constant key applied to array of integers
        // Pattern: @(N,N,N,...) | %{ [char]($_ -bxor KEY) }
        var xorPattern = @"@?\(\s*(\d{1,3}(?:\s*,\s*\d{1,3}){3,})\s*\)\s*\|\s*(?:ForEach-Object|ForEach|%)\s*\{[^}]*-bxor\s+(\d+|0x[0-9A-Fa-f]+)";
        foreach (Match m in Regex.Matches(text, xorPattern, RegexOptions.IgnoreCase))
        {
            try
            {
                string keyStr = m.Groups[2].Value;
                int key = keyStr.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
                    ? Convert.ToInt32(keyStr, 16) : int.Parse(keyStr);

                var sb = new StringBuilder();
                foreach (var part in m.Groups[1].Value.Split(','))
                {
                    if (int.TryParse(part.Trim(), out int val))
                    {
                        int decoded = val ^ key;
                        if (decoded >= 0x20 && decoded <= 0x7E)
                            sb.Append((char)decoded);
                    }
                }
                if (sb.Length >= 3)
                    LayerWriter.WriteLayer($"AST: resolved XOR decode (key=0x{key:X2})", content: sb.ToString(), source: "ast", outDir: outDir);
            }
            catch { }
        }

        // Detect ROT-N (Caesar cipher) applied to array of integers
        // Pattern: @(N,N,N,...) | %{ [char]($_ - N) } or [char]($_ + N)
        var rotPattern = @"@?\(\s*(\d{1,3}(?:\s*,\s*\d{1,3}){3,})\s*\)\s*\|\s*(?:ForEach-Object|ForEach|%)\s*\{[^}]*\[char\]\s*\(\s*\$_\s*([+-])\s*(\d{1,3})\s*\)";
        foreach (Match m in Regex.Matches(text, rotPattern, RegexOptions.IgnoreCase))
        {
            try
            {
                string op = m.Groups[2].Value;
                int shift = int.Parse(m.Groups[3].Value);

                var sb = new StringBuilder();
                foreach (var part in m.Groups[1].Value.Split(','))
                {
                    if (int.TryParse(part.Trim(), out int val))
                    {
                        int decoded = op == "+" ? val + shift : val - shift;
                        if (decoded >= 0x20 && decoded <= 0x7E)
                            sb.Append((char)decoded);
                    }
                }
                if (sb.Length >= 3)
                    LayerWriter.WriteLayer($"AST: resolved ROT-{shift} decode", content: sb.ToString(), source: "ast", outDir: outDir);
            }
            catch { }
        }
    }

    /// <summary>
    /// Detect reflection-based shellcode runner patterns (GetDelegateForFunctionPointer,
    /// DefineDynamicAssembly, UnsafeNativeMethods) and extract embedded payloads.
    /// These scripts avoid Add-Type/P-Invoke by using pure .NET reflection APIs.
    /// </summary>
    private static void DetectReflectionShellcode(string scriptText, string outDir)
    {
        // Indicators of reflection-based shellcode execution
        bool hasGetDelegate = Regex.IsMatch(scriptText, @"(?i)GetDelegateForFunctionPointer");
        bool hasDynAssembly = Regex.IsMatch(scriptText, @"(?i)DefineDynamicAssembly");
        bool hasUnsafe = Regex.IsMatch(scriptText, @"(?i)UnsafeNativeMethods");
        bool hasGetProcAddr = Regex.IsMatch(scriptText, @"(?i)GetProcAddress|GetModuleHandle");

        int score = (hasGetDelegate ? 1 : 0) + (hasDynAssembly ? 1 : 0) +
                    (hasUnsafe ? 1 : 0) + (hasGetProcAddr ? 1 : 0);

        if (score < 2) return;

        var indicators = new System.Collections.Generic.List<string>();
        if (hasGetDelegate) indicators.Add("GetDelegateForFunctionPointer");
        if (hasDynAssembly) indicators.Add("DefineDynamicAssembly");
        if (hasUnsafe) indicators.Add("UnsafeNativeMethods");
        if (hasGetProcAddr) indicators.Add("GetProcAddress/GetModuleHandle");

        // Try to extract embedded shellcode from base64
        var b64Match = Regex.Match(scriptText,
            @"(?i)\[(?:System\.)?Convert\]::FromBase64String\s*\(\s*[""']([A-Za-z0-9+/=]{4,})[""']\s*\)");
        byte[]? shellcode = null;
        if (b64Match.Success)
        {
            try { shellcode = Convert.FromBase64String(b64Match.Groups[1].Value); }
            catch { }
        }

        // Also check for byte array literal: [Byte[]]$var = @(0x90, ...)
        if (shellcode == null)
        {
            var byteMatch = Regex.Match(scriptText,
                @"(?i)\[Byte\[\]\]\s*\$\w+\s*=\s*@?\s*\(([^)]+)\)");
            if (byteMatch.Success)
            {
                try
                {
                    var parts = byteMatch.Groups[1].Value.Split(',');
                    shellcode = new byte[parts.Length];
                    for (int i = 0; i < parts.Length; i++)
                    {
                        string p = parts[i].Trim();
                        shellcode[i] = p.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
                            ? Convert.ToByte(p.Substring(2), 16)
                            : byte.Parse(p);
                    }
                }
                catch { shellcode = null; }
            }
        }

        string desc = $"Reflection shellcode runner detected ({string.Join(", ", indicators)})";

        if (shellcode != null && shellcode.Length > 0)
        {
            LayerWriter.WriteLayer($"{desc} — {shellcode.Length} bytes shellcode extracted",
                binaryContent: shellcode, source: "ast", outDir: outDir);
        }
        else
        {
            // Write the script as a text layer for human analysis
            LayerWriter.WriteLayer(desc, content: scriptText, source: "ast", outDir: outDir);
        }
    }
}
