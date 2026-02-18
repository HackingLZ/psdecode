using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Json;

namespace PsDecode.Analysis;

/// <summary>
/// Writes layer files (text, binary, metadata) with dedup and 32-layer cap.
/// Thread-safe via locking.
/// </summary>
public static class LayerWriter
{
    private static readonly object _lock = new();
    private static readonly HashSet<string> _seenKeys = new();
    private static readonly HashSet<string> _seenContent = new();
    private static int _layerCount = 0;
    private const int MaxLayers = 32;

    public static void Reset()
    {
        lock (_lock)
        {
            _seenKeys.Clear();
            _seenContent.Clear();
            _layerCount = 0;
        }
    }

    /// <summary>
    /// Gets the current layer count by scanning existing layer files in the output directory.
    /// </summary>
    public static int GetLayerCount(string outDir)
    {
        int max = 0;
        if (!Directory.Exists(outDir)) return 0;

        foreach (var f in Directory.GetFiles(outDir, "layer_*"))
        {
            string name = Path.GetFileNameWithoutExtension(f);
            var parts = name.Split('_');
            if (parts.Length >= 2 && int.TryParse(parts[1], out int num) && num > max)
                max = num;
        }

        lock (_lock)
        {
            if (max > _layerCount)
                _layerCount = max;
        }
        return max;
    }

    public static void WriteLayer(string description, string? content = null, byte[]? binaryContent = null,
        string source = "runtime", string? outDir = null)
    {
        if (outDir == null) return;

        lock (_lock)
        {
            if (_layerCount >= MaxLayers) return;
            if (binaryContent == null && string.IsNullOrWhiteSpace(content)) return;

            // Dedup using description+content (catches exact repeats)
            string dedupKey = binaryContent != null
                ? $"{description}|binary:{binaryContent.Length}"
                : $"{description}|{content}";
            if (!_seenKeys.Add(dedupKey)) return;

            // Content-only dedup: skip if identical content was already emitted under a
            // different description (e.g., ScriptBlock.Invoke echoing ScriptHost content)
            if (binaryContent == null && content != null)
            {
                string contentKey = content.Trim();
                if (contentKey.Length > 0 && !_seenContent.Add(contentKey)) return;
            }

            _layerCount++;
            int layerNum = _layerCount;

            if (binaryContent != null && binaryContent.Length > 0)
            {
                string outFile = Path.Combine(outDir, $"layer_{layerNum}.bin");
                File.WriteAllText(outFile + ".desc", $"#DESC: {description}", Encoding.UTF8);
                File.WriteAllBytes(outFile, binaryContent);
            }
            else
            {
                string outFile = Path.Combine(outDir, $"layer_{layerNum}.txt");
                string fullContent = $"#DESC: {description}\n{content}";
                File.WriteAllText(outFile, fullContent, Encoding.UTF8);
            }

            // Write metadata JSON
            var meta = new Dictionary<string, object>
            {
                ["layer"] = layerNum,
                ["source"] = source,
                ["description"] = description
            };
            string metaFile = Path.Combine(outDir, $"layer_{layerNum}.meta.json");
            File.WriteAllText(metaFile, JsonSerializer.Serialize(meta), Encoding.UTF8);
        }
    }
}
