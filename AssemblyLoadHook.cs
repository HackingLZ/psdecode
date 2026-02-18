using System;
using System.Reflection;
using System.Runtime.Loader;
using PsDecode.Analysis;

namespace PsDecode;

/// <summary>
/// Hooks .NET assembly loading to capture reflective payloads loaded via
/// [System.Reflection.Assembly]::Load(byte[]) and similar methods.
/// </summary>
public sealed class AssemblyLoadHook : IDisposable
{
    private readonly string _outputDir;
    private readonly bool _verbose;
    private bool _active;

    // Track assemblies that were already loaded before we started
    private readonly HashSet<string> _preExisting = new(StringComparer.OrdinalIgnoreCase);

    public AssemblyLoadHook(string outputDir, bool verbose)
    {
        _outputDir = outputDir;
        _verbose = verbose;
    }

    public void Install()
    {
        // Snapshot assemblies already loaded (PS SDK, .NET runtime, etc.)
        foreach (var asm in AppDomain.CurrentDomain.GetAssemblies())
        {
            string key = GetAssemblyKey(asm);
            _preExisting.Add(key);
        }

        _active = true;
        AppDomain.CurrentDomain.AssemblyLoad += OnAssemblyLoad;
    }

    public void Dispose()
    {
        _active = false;
        AppDomain.CurrentDomain.AssemblyLoad -= OnAssemblyLoad;
    }

    private void OnAssemblyLoad(object? sender, AssemblyLoadEventArgs args)
    {
        if (!_active) return;

        var asm = args.LoadedAssembly;
        string key = GetAssemblyKey(asm);

        // Skip assemblies that were already loaded before sandbox execution
        if (_preExisting.Contains(key)) return;

        // Skip known PowerShell/runtime assemblies loaded during normal execution
        string? name = asm.GetName().Name;
        if (name != null && IsKnownRuntimeAssembly(name)) return;

        // This is a new assembly loaded during malware execution — capture it
        try
        {
            byte[]? bytes = null;
            string description;

            // Try to get the raw bytes if it was loaded from a file
            if (!string.IsNullOrEmpty(asm.Location) && File.Exists(asm.Location))
            {
                bytes = File.ReadAllBytes(asm.Location);
                description = $"Reflective .NET assembly loaded: {Path.GetFileName(asm.Location)} ({bytes.Length} bytes)";
            }
            else if (asm.IsDynamic)
            {
                // Dynamic assemblies (Reflection.Emit) — can't get bytes but log it
                description = $"Dynamic .NET assembly generated: {name ?? "anonymous"}";
                LayerWriter.WriteLayer(description,
                    content: $"Assembly: {asm.FullName}\nDynamic: true\nModules: {string.Join(", ", asm.GetModules().Select(m => m.Name))}",
                    source: "runtime", outDir: _outputDir);

                if (_verbose)
                    Console.Error.WriteLine($"AssemblyHook: Dynamic assembly — {asm.FullName}");
                return;
            }
            else
            {
                // In-memory loaded assembly (Assembly.Load(byte[])) — this is the prime target
                // Try to extract bytes via the ManifestModule
                description = $"Reflective .NET assembly loaded in-memory: {name ?? "unknown"} ({asm.FullName})";

                // We can't directly get bytes from an in-memory assembly in .NET Core,
                // but we log its metadata for analysis
                var modules = asm.GetModules();
                var types = new List<string>();
                try
                {
                    foreach (var t in asm.GetExportedTypes())
                        types.Add(t.FullName ?? t.Name);
                }
                catch { }

                var content = $"Assembly: {asm.FullName}\nIn-memory: true";
                if (types.Count > 0)
                    content += $"\nExported types:\n  {string.Join("\n  ", types.Take(50))}";

                LayerWriter.WriteLayer(description, content: content,
                    source: "runtime", outDir: _outputDir);

                if (_verbose)
                    Console.Error.WriteLine($"AssemblyHook: In-memory load — {asm.FullName}");
                return;
            }

            if (bytes != null && bytes.Length > 0)
            {
                LayerWriter.WriteLayer(description, binaryContent: bytes,
                    source: "runtime", outDir: _outputDir);
            }

            if (_verbose)
                Console.Error.WriteLine($"AssemblyHook: Captured {description}");
        }
        catch (Exception ex)
        {
            if (_verbose)
                Console.Error.WriteLine($"AssemblyHook: Failed to capture {key}: {ex.Message}");
        }
    }

    private static string GetAssemblyKey(Assembly asm)
    {
        return asm.FullName ?? asm.GetName().Name ?? asm.GetHashCode().ToString();
    }

    private static bool IsKnownRuntimeAssembly(string name)
    {
        // PowerShell SDK, .NET runtime, and NuGet assemblies that load on-demand
        return name.StartsWith("System.", StringComparison.Ordinal)
            || name.StartsWith("Microsoft.PowerShell.", StringComparison.Ordinal)
            || name.StartsWith("Microsoft.Management.", StringComparison.Ordinal)
            || name.StartsWith("Microsoft.Win32.", StringComparison.Ordinal)
            || name.StartsWith("Microsoft.CSharp", StringComparison.Ordinal)
            || name.StartsWith("Microsoft.CodeAnalysis", StringComparison.Ordinal)
            || name.StartsWith("Microsoft.Extensions.", StringComparison.Ordinal)
            || name.StartsWith("Microsoft.ApplicationInsights", StringComparison.Ordinal)
            || name.StartsWith("Newtonsoft.", StringComparison.Ordinal)
            || name.StartsWith("NuGet.", StringComparison.Ordinal)
            || name == "netstandard"
            || name == "mscorlib"
            || name == "Anonymously Hosted DynamicMethods Assembly";
    }
}
