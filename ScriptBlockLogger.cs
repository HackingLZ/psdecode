using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics.Tracing;
using System.Management.Automation;
using System.Reflection;

namespace PsDecode;

/// <summary>
/// Engine-level script block logging via .NET EventListener.
/// Captures ALL script blocks compiled by the PowerShell engine, including those
/// created via [scriptblock]::Create() and invoked with &amp; (call operator) or .Invoke().
/// This catches bypass techniques that evade ISS-level proxy functions.
/// </summary>
public sealed class ScriptBlockLogger : EventListener
{
    private readonly ConcurrentQueue<string> _captured = new();
    private volatile bool _active;
    private readonly bool _verbose;

    // Multi-part script block reassembly buffer
    // Key: scriptBlockId, Value: (parts array, totalExpected)
    private readonly ConcurrentDictionary<string, (string?[] parts, int total)> _pending = new();

    public ScriptBlockLogger(bool verbose)
    {
        _verbose = verbose;
    }

    /// <summary>
    /// Enable PowerShell script block logging via reflection.
    /// On Linux there's no group policy, so we set the internal flag directly.
    /// </summary>
    public static bool EnableLogging(bool verbose)
    {
        try
        {
            var sbType = typeof(ScriptBlock);

            // In PS 7.4.5, the field is s_sbLoggingSettingCache : Lazy<ScriptBlockLogging>
            // ScriptBlockLogging has EnableScriptBlockLogging and EnableScriptBlockInvocationLogging
            // both as Nullable<bool> properties.
            // The field is readonly, so we can't replace the Lazy. Instead, we force-evaluate it
            // and modify the returned ScriptBlockLogging instance's properties.
            var field = sbType.GetField("s_sbLoggingSettingCache",
                BindingFlags.NonPublic | BindingFlags.Static);
            if (field != null)
            {
                var lazyObj = field.GetValue(null);
                if (lazyObj != null)
                {
                    // The Lazy evaluates to null on Linux (no group policy).
                    // We hack the Lazy's internal _value field directly to inject
                    // a ScriptBlockLogging instance with logging enabled.
                    var sblType = field.FieldType.GenericTypeArguments[0];
                    var sblInstance = Activator.CreateInstance(sblType)!;

                    // Set EnableScriptBlockLogging = true
                    var enableProp = sblType.GetProperty("EnableScriptBlockLogging");
                    if (enableProp != null)
                        enableProp.SetValue(sblInstance, (bool?)true);

                    var enableInvProp = sblType.GetProperty("EnableScriptBlockInvocationLogging");
                    if (enableInvProp != null)
                        enableInvProp.SetValue(sblInstance, (bool?)true);

                    // Replace the Lazy's internal cached value
                    var valueField = lazyObj.GetType().GetField("_value",
                        BindingFlags.NonPublic | BindingFlags.Instance);
                    if (valueField != null)
                    {
                        valueField.SetValue(lazyObj, sblInstance);
                        if (verbose)
                            Console.Error.WriteLine("ScriptBlockLogger: Enabled script block logging via Lazy._value injection");
                        return true;
                    }
                }
            }

            // Fallback: try older field names (Lazy<bool>)
            foreach (var name in new[] {
                "s_scriptBlockLoggingExplicitlyEnabled",
                "_scriptBlockLoggingExplicitlyEnabled" })
            {
                var fallbackField = sbType.GetField(name, BindingFlags.NonPublic | BindingFlags.Static);
                if (fallbackField != null && fallbackField.FieldType == typeof(Lazy<bool>))
                {
                    fallbackField.SetValue(null, new Lazy<bool>(() => true));
                    if (verbose)
                        Console.Error.WriteLine($"ScriptBlockLogger: Enabled via {name}");
                    return true;
                }
            }

            if (verbose)
                Console.Error.WriteLine("ScriptBlockLogger: Could not enable logging via reflection");
            return false;
        }
        catch (Exception ex)
        {
            if (verbose)
                Console.Error.WriteLine($"ScriptBlockLogger: EnableLogging failed: {ex.Message}");
            return false;
        }
    }

    /// <summary>
    /// Checks if a script block text belongs to our own proxy/helper code.
    /// </summary>
    private static bool IsOwnCode(string text)
    {
        // Our proxy function signatures and helper code (by function/variable name)
        if (text.Contains("Process-CapturedLayer") ||
            text.Contains("Write-Layer") ||
            text.Contains("script:LayerCount") ||
            text.Contains("script:SeenHashes") ||
            text.Contains("script:OutputDir") ||
            text.Contains("Decode-B64Payload") ||
            text.Contains("Decode-Base64Safely") ||
            text.Contains("Parse-PowerShellArgs") ||
            text.Contains("Test-BinaryPayload") ||
            text.Contains("Extract-ShellcodeBytes") ||
            text.Contains("script:RealAddType") ||
            text.Contains("script:SBInvokeGuard") ||
            text.Contains("Update-TypeData") ||
            text.Contains("FakeRegistry") ||
            text.Contains("deob_fakeroot") ||
            text.Contains("SessionStateFunctionEntry"))
        {
            return true;
        }

        // Match the BODY of our internal functions (ScriptBlock events deliver bodies,
        // not the function definition wrapper, so the function name isn't in the text).
        // Parse-PowerShellArgs body: starts with param($ArgString, $Source) and contains
        // the distinctive abbreviated regex for -WindowStyle
        if (text.Contains("$ArgString") && text.Contains("-replace '(?i)[-/]"))
            return true;

        // Decode-B64Payload body: distinctive param block
        if (text.Contains("$B64") && text.Contains("$nullCount") && text.Contains("$checkLen"))
            return true;

        // Our ETS ScriptBlock.Invoke override body
        if (text.Contains("SBInvokeGuard"))
            return true;

        // Module shadow Invoke-Expression body
        if (text.Contains("module-qualified call (layer") ||
            text.Contains("Skip serialized response objects") ||
            text.Contains("IEX intercepted"))
            return true;

        // PS engine module/command resolution noise
        if (text.StartsWith("Microsoft.PowerShell.", StringComparison.Ordinal) ||
            text.StartsWith("& $script:", StringComparison.Ordinal))
        {
            return true;
        }

        // PS engine internal property getters (FileSystemProvider DriveInfo, etc.)
        if (text.Contains("Provider.ImplementingType") ||
            text.Contains("Microsoft.PowerShell.Commands.FileSystemProvider"))
        {
            return true;
        }

        // Stub hook bodies (Test-Connection, Test-NetConnection, Get-LocalUser, etc.)
        // These contain distinctive marker patterns from our proxy functions.
        // Check both full and partial (truncated multi-part) content.
        if (text.Contains("IPV4Address = '1.1.1.1'") ||
            text.Contains("TcpTestSucceeded") ||
            text.Contains("PingReplyDetails") ||
            text.Contains("ResponseTime = (Get-Random") ||
            (text.Contains("$ComputerName") && text.Contains("$Count = 4") && text.Contains("$Quiet")))
        {
            return true;
        }

        // Get-WmiObject/CIM stub bodies
        if (text.Contains("Win32_OperatingSystem") && text.Contains("PSCustomObject") && text.Contains("BuildNumber"))
            return true;
        if (text.Contains("Win32_ComputerSystem") && text.Contains("PSCustomObject") && text.Contains("TotalPhysicalMemory"))
            return true;

        return false;
    }

    public void Start() => _active = true;
    public void Stop() => _active = false;

    public string[] GetCapturedBlocks()
    {
        // Flush any incomplete multi-part blocks (partial captures are still useful)
        foreach (var kvp in _pending)
        {
            var (parts, total) = kvp.Value;
            var assembled = new System.Text.StringBuilder();
            for (int i = 0; i < total; i++)
            {
                if (parts[i] != null)
                    assembled.Append(parts[i]);
            }
            string text = assembled.ToString();
            if (text.Length > 30 && !IsOwnCode(text))
                _captured.Enqueue(text);
        }
        _pending.Clear();

        return _captured.ToArray();
    }

    protected override void OnEventSourceCreated(EventSource eventSource)
    {
        // Subscribe to PowerShell-related EventSources for script block events
        if (eventSource.Name.Contains("PowerShell") || eventSource.Name.Contains("powershell"))
        {
            EnableEvents(eventSource, EventLevel.Verbose, EventKeywords.All);
        }
    }

    protected override void OnEventWritten(EventWrittenEventArgs eventData)
    {
        if (!_active) return;
        if (eventData.Payload == null || eventData.Payload.Count == 0) return;

        // Event 4104 (ScriptBlock compile) has structured payload:
        //   [0] = messageNumber (int, 1-based)
        //   [1] = messageTotal (int)
        //   [2] = scriptBlockText (string, this part's content)
        //   [3] = scriptBlockId (string/Guid)
        // Large script blocks are split across multiple events (messageTotal > 1).
        // We must reassemble them before enqueuing.
        try
        {
            // Try structured reassembly for Event 4104
            if (eventData.Payload.Count >= 4 &&
                eventData.Payload[0] is int messageNumber &&
                eventData.Payload[1] is int messageTotal &&
                eventData.Payload[2] is string scriptText &&
                eventData.Payload[3] is string scriptBlockId &&
                messageTotal > 0 && messageNumber > 0)
            {
                if (scriptText.Length < 10) return;

                if (messageTotal == 1)
                {
                    // Single-part block, enqueue directly
                    if (!IsOwnCode(scriptText))
                        _captured.Enqueue(scriptText);
                    return;
                }

                // Multi-part block: buffer and reassemble
                var entry = _pending.GetOrAdd(scriptBlockId, _ => (new string?[messageTotal], messageTotal));
                int idx = messageNumber - 1; // 0-based
                if (idx >= 0 && idx < entry.parts.Length)
                    entry.parts[idx] = scriptText;

                // Check if all parts are collected
                bool complete = true;
                for (int p = 0; p < entry.total; p++)
                {
                    if (entry.parts[p] == null) { complete = false; break; }
                }

                if (complete)
                {
                    _pending.TryRemove(scriptBlockId, out _);
                    string fullText = string.Concat(entry.parts);
                    if (fullText.Length > 30 && !IsOwnCode(fullText))
                        _captured.Enqueue(fullText);
                }
                return;
            }

            // Fallback: scan all string payloads for non-structured events
            for (int i = 0; i < eventData.Payload.Count; i++)
            {
                if (eventData.Payload[i] is string text && text.Length > 30)
                {
                    if (IsOwnCode(text))
                        continue;

                    _captured.Enqueue(text);
                }
            }
        }
        catch
        {
            // Don't let logging errors crash the sandbox
        }
    }
}
