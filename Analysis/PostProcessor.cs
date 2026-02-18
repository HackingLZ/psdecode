using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;

namespace PsDecode.Analysis;

/// <summary>
/// Post-processes text layers to extract binary artifacts from string-replace chains
/// and byte array constructions that were captured as text.
/// </summary>
public static class PostProcessor
{
    public static void Run(string outDir)
    {
        // Sync layer count with highest existing layer number
        LayerWriter.GetLayerCount(outDir);

        var textLayers = Directory.GetFiles(outDir, "layer_*.txt");
        foreach (var layerFile in textLayers)
        {
            string raw = File.ReadAllText(layerFile);
            var parts = raw.Split('\n', 2);
            if (parts.Length < 2) continue;
            string body = parts[1];
            if (string.IsNullOrWhiteSpace(body)) continue;

            // Build variable assignment map
            var varMap = new Dictionary<string, string>();
            foreach (Match m in Regex.Matches(body, @"(\$\w+)\s*=\s*""([^""]*)"""))
                varMap[m.Groups[1].Value] = m.Groups[2].Value;
            foreach (Match m in Regex.Matches(body, @"(\$\w+)\s*=\s*'([^']*)'"))
                varMap[m.Groups[1].Value] = m.Groups[2].Value;

            // Find [byte[]] cast with variable.replace(...).Split(...)
            foreach (Match bp in Regex.Matches(body,
                @"\[byte\[\]\]\s*(\$\w+)\s*=\s*(\$\w+)\s*((?:\.replace\s*\([^)]+\)\s*)+)\.Split\s*\(\s*[""']([^""'])[""']\s*\)",
                RegexOptions.IgnoreCase))
            {
                string srcVar = bp.Groups[2].Value;
                string replaceChain = bp.Groups[3].Value;
                string splitChar = bp.Groups[4].Value;

                if (!varMap.TryGetValue(srcVar, out string? baseStr)) continue;

                try
                {
                    // Apply replace chain manually
                    string result = baseStr;
                    foreach (Match rm in Regex.Matches(replaceChain, @"\.replace\s*\(\s*[""']([^""']*)[""']\s*,\s*[""']([^""']*)[""']\s*\)", RegexOptions.IgnoreCase))
                    {
                        result = result.Replace(rm.Groups[1].Value, rm.Groups[2].Value);
                    }

                    string[] byteParts = result.Split(splitChar[0], StringSplitOptions.RemoveEmptyEntries);
                    if (byteParts.Length >= 4)
                    {
                        var bytes = new List<byte>();
                        bool allValid = true;
                        foreach (string s in byteParts)
                        {
                            string trimmed = s.Trim();
                            if (Regex.IsMatch(trimmed, @"^0x[0-9A-Fa-f]{1,2}$"))
                                bytes.Add(Convert.ToByte(trimmed.Substring(2), 16));
                            else if (Regex.IsMatch(trimmed, @"^\d{1,3}$") && int.Parse(trimmed) <= 255)
                                bytes.Add((byte)int.Parse(trimmed));
                            else { allValid = false; break; }
                        }

                        if (allValid && bytes.Count >= 4)
                        {
                            string fileName = Path.GetFileName(layerFile);
                            LayerWriter.WriteLayer(
                                $"Extracted shellcode bytes from {fileName} ({bytes.Count} bytes)",
                                binaryContent: bytes.ToArray(), source: "postprocess", outDir: outDir);
                        }
                    }
                }
                catch { }
            }

            // Find parenthesized string with .replace(...) chains
            foreach (Match pm in Regex.Matches(body,
                @"\(\s*""([^""]+)""\s*\)((?:\s*\.replace\s*\([^)]+\))+)", RegexOptions.IgnoreCase))
            {
                try
                {
                    string result = pm.Groups[1].Value;
                    foreach (Match rm in Regex.Matches(pm.Groups[2].Value,
                        @"\.replace\s*\(\s*[""']([^""']*)[""']\s*,\s*[""']([^""']*)[""']\s*\)", RegexOptions.IgnoreCase))
                    {
                        result = result.Replace(rm.Groups[1].Value, rm.Groups[2].Value);
                    }

                    if (Regex.IsMatch(result, @"^[\s0-9a-fA-FxX,.\s]+$"))
                    {
                        string[] byteParts = Regex.Split(result, @"[,\s]+")
                            .Where(s => s.Trim() != "").ToArray();

                        if (byteParts.Length >= 4)
                        {
                            var bytes = new List<byte>();
                            bool allValid = true;
                            foreach (string s in byteParts)
                            {
                                string trimmed = s.Trim();
                                if (Regex.IsMatch(trimmed, @"^0x[0-9A-Fa-f]{1,2}$"))
                                    bytes.Add(Convert.ToByte(trimmed.Substring(2), 16));
                                else if (Regex.IsMatch(trimmed, @"^\d{1,3}$") && int.Parse(trimmed) <= 255)
                                    bytes.Add((byte)int.Parse(trimmed));
                                else { allValid = false; break; }
                            }

                            if (allValid && bytes.Count >= 4)
                            {
                                string fileName = Path.GetFileName(layerFile);
                                LayerWriter.WriteLayer(
                                    $"Extracted patched bytes from {fileName} ({bytes.Count} bytes)",
                                    binaryContent: bytes.ToArray(), source: "postprocess", outDir: outDir);
                            }
                        }
                    }
                }
                catch { }
            }
        }
    }
}
