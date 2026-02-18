using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using PsDecode.Analysis;

namespace PsDecode;

class Program
{
    const string Version = "2.0.0";

    static int Main(string[] args)
    {
        // PowerShell SDK requires PSHOME and PSModulePath to find core modules
        string appDir = AppContext.BaseDirectory;

        // Find the Modules directory - could be at multiple locations depending on build type
        string? modulesDir = null;
        string[] candidatePaths = {
            Path.Combine(appDir, "Modules"),
            Path.Combine(appDir, "runtimes", "unix", "lib", "net8.0", "Modules"),
            Path.Combine(appDir, "..", "runtimes", "unix", "lib", "net8.0", "Modules"),
        };
        foreach (var path in candidatePaths)
        {
            if (Directory.Exists(path)) { modulesDir = Path.GetFullPath(path); break; }
        }

        // Set PSHOME to the directory containing the Modules folder
        string psHome = modulesDir != null ? Path.GetDirectoryName(modulesDir)! : appDir;
        System.Environment.SetEnvironmentVariable("PSHOME", psHome);

        if (modulesDir != null)
            System.Environment.SetEnvironmentVariable("PSModulePath", modulesDir);

        var opts = ParseArgs(args);
        if (opts == null) return 1;
        if (opts.ShowHelp) { PrintUsage(); return 0; }
        if (opts.ShowVersion) { Console.WriteLine($"psdecode v{Version}"); return 0; }

        string scriptText;
        string fileName;

        if (opts.InputFile == "-")
        {
            scriptText = Console.In.ReadToEnd();
            fileName = "stdin";
        }
        else
        {
            if (!File.Exists(opts.InputFile))
            {
                Console.Error.WriteLine($"\x1b[0;31mError:\x1b[0m File not found: {opts.InputFile}");
                return 1;
            }
            scriptText = File.ReadAllText(opts.InputFile);
            fileName = Path.GetFileName(opts.InputFile);
        }

        if (string.IsNullOrWhiteSpace(scriptText))
        {
            Console.Error.WriteLine($"\x1b[0;31mError:\x1b[0m Empty input");
            return 1;
        }

        // Reject excessively large inputs to prevent OOM
        const int MaxInputSize = 50 * 1024 * 1024; // 50 MB
        if (scriptText.Length > MaxInputSize)
        {
            Console.Error.WriteLine($"\x1b[0;31mError:\x1b[0m Input too large ({scriptText.Length / 1024 / 1024}MB). Maximum is 50MB.");
            return 1;
        }

        // Create temp output directory
        var tmpDir = Path.Combine(Path.GetTempPath(), $"psdecode_{Path.GetRandomFileName()}");
        Directory.CreateDirectory(tmpDir);

        try
        {
            // Reset layer state (important when processing multiple files or reusing process)
            LayerWriter.Reset();

            // Run deobfuscation
            var sandbox = new Sandbox(tmpDir, opts.Timeout, opts.Verbose);
            sandbox.Execute(scriptText);

            // Collect layers
            var textLayers = Directory.GetFiles(tmpDir, "layer_*.txt").OrderBy(f => ExtractLayerNum(f)).ToList();
            var binLayers = Directory.GetFiles(tmpDir, "layer_*.bin").OrderBy(f => ExtractLayerNum(f)).ToList();
            int totalLayers = textLayers.Count + binLayers.Count;

            if (totalLayers == 0)
            {
                if (opts.JsonMode)
                    Console.WriteLine($"{{\"file\":\"{JsonEscape(fileName)}\",\"layers\":[],\"total_layers\":0}}");
                else
                    Console.Error.WriteLine("\x1b[1;33mNo layers extracted.\x1b[0m The script may not contain deobfuscatable content.");
                return 0;
            }

            // Run MITRE tagging
            MitreTagging.TagLayers(tmpDir);

            // Copy to output directory if requested
            // Creates a per-sample subfolder based on the input filename
            string? sampleOutputDir = null;
            if (!string.IsNullOrEmpty(opts.OutputDir))
            {
                string safeName = Path.GetFileNameWithoutExtension(fileName);
                sampleOutputDir = Path.Combine(opts.OutputDir, safeName);
                Directory.CreateDirectory(sampleOutputDir);
                foreach (var f in Directory.GetFiles(tmpDir, "layer_*"))
                    File.Copy(f, Path.Combine(sampleOutputDir, Path.GetFileName(f)), true);
                if (!opts.JsonMode && !opts.Quiet)
                    Console.Error.WriteLine($"\x1b[0;32mLayers saved to:\x1b[0m {sampleOutputDir}");
            }

            // Tags-only mode
            if (opts.TagsOnly)
            {
                PrintTagsSummary(tmpDir, fileName);
                return 0;
            }

            // JSON mode
            if (opts.JsonMode)
            {
                PrintJson(tmpDir, fileName, textLayers, binLayers, totalLayers);
                return 0;
            }

            // Pretty-print mode
            PrintLayers(Console.Out, tmpDir, fileName, textLayers, binLayers, totalLayers, opts, useColors: !Console.IsOutputRedirected);

            // Write report file if requested
            if (opts.ReportToFile)
            {
                string reportPath;
                if (sampleOutputDir != null)
                    reportPath = Path.Combine(sampleOutputDir, "report.txt");
                else if (!string.IsNullOrEmpty(opts.OutputDir))
                    reportPath = Path.Combine(opts.OutputDir, "report.txt");
                else
                    reportPath = Path.ChangeExtension(opts.InputFile == "-" ? "stdin" : opts.InputFile, ".report.txt");

                using var sw = new StreamWriter(reportPath, false, Encoding.UTF8);
                PrintLayers(sw, tmpDir, fileName, textLayers, binLayers, totalLayers, opts, useColors: false);
                Console.Error.WriteLine($"\x1b[0;32mReport written to:\x1b[0m {reportPath}");
            }

            return 0;
        }
        finally
        {
            try { Directory.Delete(tmpDir, true); } catch { }
        }
    }

    static int ExtractLayerNum(string path)
    {
        var name = Path.GetFileNameWithoutExtension(path);
        var parts = name.Split('_');
        if (parts.Length >= 2 && int.TryParse(parts[1], out int num)) return num;
        return 0;
    }

    static void PrintLayers(TextWriter w, string tmpDir, string fileName, List<string> textLayers, List<string> binLayers, int totalLayers, Options opts, bool useColors)
    {
        string RED = useColors ? "\x1b[0;31m" : "";
        string GREEN = useColors ? "\x1b[0;32m" : "";
        string YELLOW = useColors ? "\x1b[1;33m" : "";
        string BLUE = useColors ? "\x1b[0;34m" : "";
        string CYAN = useColors ? "\x1b[0;36m" : "";
        string MAGENTA = useColors ? "\x1b[0;35m" : "";
        string BOLD = useColors ? "\x1b[1m" : "";
        string DIM = useColors ? "\x1b[2m" : "";
        string RESET = useColors ? "\x1b[0m" : "";

        if (!opts.Quiet)
        {
            w.WriteLine($"\n{BOLD}{CYAN}=== psdecode ==={RESET} {fileName}");
            w.WriteLine($"{DIM}Layers extracted: {totalLayers}{RESET}\n");
        }

        // Merge and sort all layers by number
        var allLayers = textLayers.Concat(binLayers).OrderBy(f => ExtractLayerNum(f)).ToList();

        foreach (var f in allLayers)
        {
            int num = ExtractLayerNum(f);

            if (f.EndsWith(".bin"))
            {
                var fi = new FileInfo(f);
                long size = fi.Length;
                string desc = "Binary payload";
                string descFile = f + ".desc";
                if (File.Exists(descFile))
                    desc = File.ReadAllText(descFile).TrimStart('#', 'D', 'E', 'S', 'C', ':', ' ').Trim();

                if (opts.Quiet) continue;

                w.WriteLine($"{BOLD}{MAGENTA}--- Layer {num} {RESET}{MAGENTA}[BINARY: {size} bytes]{RESET}");
                w.WriteLine($"{DIM}{desc}{RESET}");

                if (opts.ShowBinaries)
                {
                    var bytes = File.ReadAllBytes(f);
                    int showLen = Math.Min(256, bytes.Length);
                    w.Write(DIM);
                    PrintHexDump(w, bytes, showLen);
                    if (size > 256)
                        w.WriteLine($"  ... ({size - 256} more bytes)");
                    w.Write(RESET);
                }
                else
                {
                    var bytes = File.ReadAllBytes(f);
                    int showLen = Math.Min(16, bytes.Length);
                    string hex = string.Join(" ", bytes.Take(showLen).Select(b => b.ToString("x2")));
                    w.WriteLine($"  {DIM}{hex}{RESET}");

                    if (bytes.Length >= 2)
                    {
                        string magic = $"{bytes[0]:x2}{bytes[1]:x2}";
                        switch (magic)
                        {
                            case "4d5a": w.WriteLine($"  {YELLOW}PE executable (MZ header){RESET}"); break;
                            case "7f45": w.WriteLine($"  {YELLOW}ELF executable{RESET}"); break;
                            case "504b": w.WriteLine($"  {YELLOW}ZIP/PKZIP archive{RESET}"); break;
                            default:
                                if (bytes.Length >= 2 && bytes[0] == 0x90 && bytes[1] == 0x90)
                                    w.WriteLine($"  {YELLOW}Possible shellcode (NOP sled detected){RESET}");
                                break;
                        }
                    }
                }
                w.WriteLine();
            }
            else
            {
                var lines = File.ReadAllLines(f);
                string desc = lines.Length > 0 ? lines[0].Replace("#DESC: ", "") : "";
                string body = lines.Length > 1 ? string.Join("\n", lines.Skip(1)).Replace("\0", "") : "";
                int lineCount = body.Split('\n').Length;

                if (opts.Quiet && f != allLayers.Last()) continue;

                string layerColor = desc switch
                {
                    var d when d.Contains("AST:") => BLUE,
                    var d when d.Contains("IEX") => GREEN,
                    var d when d.Contains("module-qual") => RED,
                    var d when d.Contains("Add-Type") => MAGENTA,
                    var d when d.Contains("shellcode", StringComparison.OrdinalIgnoreCase) => RED,
                    var d when d.Contains("SecureString") => YELLOW,
                    var d when d.Contains("File drop") => YELLOW,
                    _ => CYAN
                };

                w.WriteLine($"{BOLD}{layerColor}--- Layer {num} {RESET}{layerColor}[{desc}]{RESET}");

                if (opts.Raw)
                {
                    w.WriteLine(body);
                }
                else
                {
                    if (lineCount > 50)
                    {
                        var bodyLines = body.Split('\n');
                        w.WriteLine(string.Join("\n", bodyLines.Take(40)));
                        w.WriteLine($"{DIM}  ... ({lineCount - 40} more lines, use -r for full output){RESET}");
                    }
                    else
                    {
                        w.WriteLine(body);
                    }
                }

                // Per-layer IOCs and MITRE tags
                if (!opts.Quiet)
                {
                    string fullText = desc + " " + body;
                    PrintLayerIOCs(w, fullText, DIM, YELLOW, RESET);
                    PrintLayerTags(w, tmpDir, num, DIM, RESET);
                }
                w.WriteLine();
            }
        }

        // Behavior summary
        if (!opts.Quiet)
        {
            PrintBehaviorSummary(w, tmpDir, BOLD, CYAN, RESET);
        }

        // File drop summary
        if (!opts.Quiet)
        {
            PrintFileDropSummary(w, tmpDir, BOLD, YELLOW, DIM, RESET);
        }

        // Summary line
        if (!opts.Quiet)
        {
            int dropCount = CountFileDrops(tmpDir);
            w.Write($"{DIM}---{RESET}\n");
            w.Write($"{BOLD}Summary:{RESET} {textLayers.Count} text layer(s)");
            if (binLayers.Count > 0)
                w.Write($", {binLayers.Count} binary artifact(s)");
            if (dropCount > 0)
                w.Write($", {YELLOW}{dropCount} file drop(s){RESET}");
            if (!string.IsNullOrEmpty(opts.OutputDir))
                w.Write($" {DIM}(saved to {opts.OutputDir}){RESET}");
            w.WriteLine();
        }
    }

    static void PrintHexDump(TextWriter w, byte[] data, int length)
    {
        for (int offset = 0; offset < length; offset += 16)
        {
            w.Write($"  {offset:x8}: ");
            int lineLen = Math.Min(16, length - offset);
            for (int i = 0; i < 16; i++)
            {
                if (i < lineLen)
                    w.Write($"{data[offset + i]:x2} ");
                else
                    w.Write("   ");
                if (i == 7) w.Write(" ");
            }
            w.Write(" ");
            for (int i = 0; i < lineLen; i++)
            {
                byte b = data[offset + i];
                w.Write(b >= 0x20 && b <= 0x7E ? (char)b : '.');
            }
            w.WriteLine();
        }
    }

    static void PrintLayerIOCs(TextWriter w, string text, string DIM, string YELLOW, string RESET)
    {
        var iocs = new List<(string type, string value)>();

        // URLs
        foreach (System.Text.RegularExpressions.Match m in
            System.Text.RegularExpressions.Regex.Matches(text, @"https?://[^\s""'<>\)\]\}]+"))
        {
            string url = m.Value.TrimEnd(',', ';', ')', ']', '}');
            if (url.Length >= 10)
                iocs.Add(("URL", url));
        }

        // IP addresses (non-loopback, non-local, non-version-number)
        foreach (System.Text.RegularExpressions.Match m in
            System.Text.RegularExpressions.Regex.Matches(text, @"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b"))
        {
            string ip = m.Groups[1].Value;
            if (ip.StartsWith("127.") || ip.StartsWith("0.") || ip.StartsWith("10.") ||
                ip.StartsWith("192.168.") || ip == "1.1.1.1" || ip == "255.255.255.255")
                continue;
            // Skip version numbers (x.0.0.0 patterns often from User-Agent strings)
            if (ip.EndsWith(".0.0.0") || ip.EndsWith(".0.0"))
                continue;
            // Skip if embedded inside a User-Agent string context
            int idx = m.Index;
            if (idx > 10)
            {
                string context = text.Substring(Math.Max(0, idx - 40), Math.Min(80, text.Length - Math.Max(0, idx - 40)));
                if (context.Contains("Chrome/") || context.Contains("Safari/") ||
                    context.Contains("Firefox/") || context.Contains("AppleWebKit/"))
                    continue;
            }
            iocs.Add(("IP", ip));
        }

        // File paths (Windows-style)
        foreach (System.Text.RegularExpressions.Match m in
            System.Text.RegularExpressions.Regex.Matches(text, @"[A-Z]:\\(?:Users|Windows|ProgramData|Program Files|Temp)[\\][^\s""'<>;]+"))
        {
            iocs.Add(("Path", m.Value));
        }

        // Registry keys
        foreach (System.Text.RegularExpressions.Match m in
            System.Text.RegularExpressions.Regex.Matches(text, @"HK(?:CU|LM|CR|U|CC):[^\s""'<>;]+"))
        {
            iocs.Add(("Registry", m.Value));
        }

        // Domains (from URLs or standalone)
        foreach (System.Text.RegularExpressions.Match m in
            System.Text.RegularExpressions.Regex.Matches(text, @"(?:https?://)?([a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z]{2,}(?:\.[a-zA-Z]{2,})*)"))
        {
            string domain = m.Groups[1].Value.ToLowerInvariant();
            if (domain.EndsWith(".exe") || domain.EndsWith(".dll") || domain.EndsWith(".ps1") ||
                domain.EndsWith(".txt") || domain.EndsWith(".zip") || domain.EndsWith(".bat"))
                continue; // Not a domain, it's a filename with extension
            // Skip common non-IOC domains
            if (domain == "system.net" || domain == "system.io" || domain.StartsWith("system.") ||
                domain == "microsoft.com" || domain.Contains("powershell"))
                continue;
        }

        // Deduplicate
        var seen = new HashSet<string>();
        var unique = new List<(string type, string value)>();
        foreach (var ioc in iocs)
        {
            if (seen.Add($"{ioc.type}:{ioc.value}"))
                unique.Add(ioc);
        }

        if (unique.Count > 0)
        {
            w.Write($"  {DIM}IOCs:");
            foreach (var (type, value) in unique)
                w.Write($" {YELLOW}[{type}]{RESET}{DIM} {value}");
            w.WriteLine(RESET);
        }
    }

    static void PrintLayerTags(TextWriter w, string tmpDir, int layerNum, string DIM, string RESET)
    {
        string metaFile = Path.Combine(tmpDir, $"layer_{layerNum}.meta.json");
        if (!File.Exists(metaFile)) return;

        try
        {
            var json = JsonDocument.Parse(File.ReadAllText(metaFile));
            if (!json.RootElement.TryGetProperty("tags", out var tagsArr)) return;

            var tagStrs = new List<string>();
            foreach (var tag in tagsArr.EnumerateArray())
            {
                string id = tag.GetProperty("id").GetString() ?? "";
                string name = tag.GetProperty("name").GetString() ?? "";
                if (!string.IsNullOrEmpty(id))
                    tagStrs.Add($"{id} ({name})");
            }

            if (tagStrs.Count > 0)
                w.WriteLine($"  {DIM}ATT&CK: {string.Join(", ", tagStrs)}{RESET}");
        }
        catch { }
    }

    static void PrintBehaviorSummary(TextWriter w, string tmpDir, string BOLD, string CYAN, string RESET)
    {
        var tags = AggregateTags(tmpDir);
        if (tags.Count == 0) return;

        w.WriteLine($"{BOLD}{CYAN}=== Behavior Summary ==={RESET}");

        string prevTactic = "";
        bool firstInTactic = true;
        foreach (var (tactic, id, name) in tags)
        {
            if (tactic != prevTactic)
            {
                if (prevTactic != "") w.WriteLine();
                w.Write($"  {BOLD}{tactic,-22}{RESET}");
                prevTactic = tactic;
                firstInTactic = true;
            }
            if (firstInTactic)
            {
                w.Write($" {id} ({name})");
                firstInTactic = false;
            }
            else
            {
                w.Write($", {id} ({name})");
            }
        }
        w.WriteLine();
        w.WriteLine();
    }

    static void PrintFileDropSummary(TextWriter w, string tmpDir, string BOLD, string YELLOW, string DIM, string RESET)
    {
        var drops = new List<(int layer, string path)>();
        foreach (var mf in Directory.GetFiles(tmpDir, "layer_*.meta.json"))
        {
            try
            {
                var json = JsonDocument.Parse(File.ReadAllText(mf));
                var root = json.RootElement;
                if (root.TryGetProperty("source", out var src) && src.GetString() == "filedrop")
                {
                    string desc = root.TryGetProperty("description", out var d) ? d.GetString() ?? "" : "";
                    string path = desc.Replace("File drop captured: ", "");
                    int layer = root.TryGetProperty("layer", out var l) ? l.GetInt32() : 0;
                    drops.Add((layer, path));
                }
            }
            catch { }
        }

        if (drops.Count == 0) return;

        w.WriteLine($"{BOLD}{YELLOW}=== File Drops ({drops.Count}) ==={RESET}");
        foreach (var (layer, path) in drops)
        {
            string layerFile = Path.Combine(tmpDir, $"layer_{layer}.txt");
            string binFile = Path.Combine(tmpDir, $"layer_{layer}.bin");
            long fsize = 0;
            if (File.Exists(binFile)) fsize = new FileInfo(binFile).Length;
            else if (File.Exists(layerFile)) fsize = new FileInfo(layerFile).Length;

            if (fsize > 0)
                w.WriteLine($"  {YELLOW}{path,-60}{RESET} {DIM}{fsize} bytes (layer {layer}){RESET}");
            else
                w.WriteLine($"  {YELLOW}{path,-60}{RESET} {DIM}(layer {layer}){RESET}");
        }
        w.WriteLine();
    }

    static int CountFileDrops(string tmpDir)
    {
        int count = 0;
        foreach (var mf in Directory.GetFiles(tmpDir, "layer_*.meta.json"))
        {
            try
            {
                string text = File.ReadAllText(mf);
                if (text.Contains("\"filedrop\"")) count++;
            }
            catch { }
        }
        return count;
    }

    static List<(string tactic, string id, string name)> AggregateTags(string tmpDir)
    {
        var seen = new HashSet<string>();
        var tags = new List<(string tactic, string id, string name)>();

        foreach (var mf in Directory.GetFiles(tmpDir, "layer_*.meta.json").OrderBy(f => f))
        {
            try
            {
                var json = JsonDocument.Parse(File.ReadAllText(mf));
                if (!json.RootElement.TryGetProperty("tags", out var tagsArr)) continue;
                foreach (var tag in tagsArr.EnumerateArray())
                {
                    string tactic = tag.GetProperty("tactic").GetString() ?? "";
                    string id = tag.GetProperty("id").GetString() ?? "";
                    string name = tag.GetProperty("name").GetString() ?? "";
                    string key = $"{tactic}|{id}|{name}";
                    if (seen.Add(key))
                        tags.Add((tactic, id, name));
                }
            }
            catch { }
        }

        return tags.OrderBy(t => t.tactic).ThenBy(t => t.id).ToList();
    }

    static void PrintTagsSummary(string tmpDir, string fileName)
    {
        bool isTty = !Console.IsOutputRedirected;
        string BOLD = isTty ? "\x1b[1m" : "";
        string CYAN = isTty ? "\x1b[0;36m" : "";
        string RESET = isTty ? "\x1b[0m" : "";

        var tags = AggregateTags(tmpDir);
        if (tags.Count == 0)
        {
            Console.WriteLine("No behavior tags detected.");
            return;
        }

        Console.WriteLine($"{BOLD}{CYAN}=== MITRE ATT&CK Behavior Tags ==={RESET} {fileName}");
        Console.WriteLine();

        string prevTactic = "";
        bool firstInTactic = true;
        foreach (var (tactic, id, name) in tags)
        {
            if (tactic != prevTactic)
            {
                if (prevTactic != "") Console.WriteLine();
                Console.Write($"  {BOLD}{tactic + ":",-22}{RESET}");
                prevTactic = tactic;
                firstInTactic = true;
            }
            if (firstInTactic)
            {
                Console.Write($" {id} ({name})");
                firstInTactic = false;
            }
            else
            {
                Console.Write($", {id} ({name})");
            }
        }
        Console.WriteLine();
        Console.WriteLine();
    }

    static void PrintJson(string tmpDir, string fileName, List<string> textLayers, List<string> binLayers, int totalLayers)
    {
        var sb = new StringBuilder();
        sb.Append($"{{\"file\":{JsonSerializer.Serialize(fileName)},\"total_layers\":{totalLayers},\"layers\":[");

        bool first = true;
        foreach (var f in textLayers)
        {
            int num = ExtractLayerNum(f);
            var lines = File.ReadAllLines(f);
            string desc = lines.Length > 0 ? lines[0].Replace("#DESC: ", "") : "";
            string content = lines.Length > 1 ? string.Join("\n", lines.Skip(1)) : "";

            if (!first) sb.Append(',');
            first = false;

            sb.Append($"{{\"layer\":{num},\"type\":\"text\",\"description\":{JsonSerializer.Serialize(desc)},\"content\":{JsonSerializer.Serialize(content)}");

            string metaFile = Path.Combine(tmpDir, $"layer_{num}.meta.json");
            if (File.Exists(metaFile))
            {
                string meta = File.ReadAllText(metaFile).Trim();
                sb.Append($",\"meta\":{meta}");

                try
                {
                    var json = JsonDocument.Parse(meta);
                    if (json.RootElement.TryGetProperty("tags", out var tags))
                    {
                        string tagsJson = tags.ToString();
                        if (tagsJson != "[]")
                            sb.Append($",\"tags\":{tagsJson}");
                    }
                }
                catch { }
            }

            sb.Append('}');
        }

        foreach (var f in binLayers)
        {
            int num = ExtractLayerNum(f);
            long size = new FileInfo(f).Length;
            string desc = "";
            string descFile = f + ".desc";
            if (File.Exists(descFile))
                desc = File.ReadAllText(descFile).Replace("#DESC: ", "").Trim();
            string hex = Convert.ToHexString(File.ReadAllBytes(f)).ToLowerInvariant();

            if (!first) sb.Append(',');
            first = false;

            sb.Append($"{{\"layer\":{num},\"type\":\"binary\",\"description\":{JsonSerializer.Serialize(desc)},\"size\":{size},\"hex\":\"{hex}\"}}");
        }

        sb.Append("]}");
        Console.WriteLine(sb.ToString());
    }

    static string JsonEscape(string s) => s.Replace("\\", "\\\\").Replace("\"", "\\\"");

    static Options? ParseArgs(string[] args)
    {
        var opts = new Options();

        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "-h":
                case "--help":
                    opts.ShowHelp = true;
                    return opts;
                case "--version":
                    opts.ShowVersion = true;
                    return opts;
                case "-o":
                case "--output":
                    if (i + 1 >= args.Length) { Console.Error.WriteLine("Error: -o requires a directory argument"); return null; }
                    opts.OutputDir = args[++i];
                    break;
                case "-j":
                case "--json":
                    opts.JsonMode = true;
                    break;
                case "-t":
                case "--timeout":
                    if (i + 1 >= args.Length) { Console.Error.WriteLine("Error: -t requires a seconds argument"); return null; }
                    if (!int.TryParse(args[++i], out int t)) { Console.Error.WriteLine("Error: invalid timeout value"); return null; }
                    opts.Timeout = Math.Min(t, 300);
                    break;
                case "-q":
                case "--quiet":
                    opts.Quiet = true;
                    break;
                case "-r":
                case "--raw":
                    opts.Raw = true;
                    break;
                case "-b":
                case "--binaries":
                    opts.ShowBinaries = true;
                    break;
                case "--tags":
                    opts.TagsOnly = true;
                    break;
                case "-R":
                case "--report":
                    opts.ReportToFile = true;
                    break;
                case "-v":
                case "--verbose":
                    opts.Verbose = true;
                    break;
                case "-":
                    if (string.IsNullOrEmpty(opts.InputFile))
                        opts.InputFile = "-";
                    else
                    {
                        Console.Error.WriteLine($"Error: Unexpected argument: {args[i]}");
                        return null;
                    }
                    break;
                default:
                    if (args[i].StartsWith('-'))
                    {
                        Console.Error.WriteLine($"Error: Unknown option: {args[i]}");
                        return null;
                    }
                    if (string.IsNullOrEmpty(opts.InputFile))
                        opts.InputFile = args[i];
                    else
                    {
                        Console.Error.WriteLine($"Error: Unexpected argument: {args[i]}");
                        return null;
                    }
                    break;
            }
        }

        if (string.IsNullOrEmpty(opts.InputFile) && !opts.ShowHelp && !opts.ShowVersion)
        {
            PrintUsage();
            return null;
        }

        return opts;
    }

    static void PrintUsage()
    {
        Console.WriteLine($@"psdecode v{Version} - PowerShell malware deobfuscation tool

USAGE:
    psdecode <script.ps1> [options]
    psdecode - [options]              (read from stdin)

OPTIONS:
    -o, --output <dir>    Save layer files to directory
    -j, --json            Output as JSON
    -t, --timeout <sec>   Execution timeout (default: 30, max: 300)
    -q, --quiet           Only print final layer
    -r, --raw             Print raw layer content (no formatting)
    -b, --binaries        Show binary layer hex dumps
    --tags                Show MITRE ATT&CK behavior tags only
    -R, --report          Write report to file (in -o dir, or <input>.report.txt)
    -v, --verbose         Show stderr diagnostics
    -h, --help            Show this help
    --version             Show version

EXAMPLES:
    psdecode suspicious.ps1
    psdecode suspicious.ps1 -o ./decoded_layers
    psdecode suspicious.ps1 -j | jq '.layers[]'
    echo 'powershell -enc SQBFAFG...' | psdecode -");
    }
}

class Options
{
    public string InputFile { get; set; } = "";
    public string OutputDir { get; set; } = "";
    public bool JsonMode { get; set; }
    public bool Quiet { get; set; }
    public bool Raw { get; set; }
    public bool ShowBinaries { get; set; }
    public bool TagsOnly { get; set; }
    public bool Verbose { get; set; }
    public bool ShowHelp { get; set; }
    public bool ShowVersion { get; set; }
    public bool ReportToFile { get; set; }
    public int Timeout { get; set; } = 30;
}
