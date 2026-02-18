using System;
using System.Collections.Concurrent;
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
        // Our proxy function signatures and helper code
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

        // PS engine module/command resolution noise
        if (text.StartsWith("Microsoft.PowerShell.", StringComparison.Ordinal) ||
            text.StartsWith("param(", StringComparison.OrdinalIgnoreCase) ||
            text.StartsWith("& $script:", StringComparison.Ordinal))
        {
            return true;
        }

        return false;
    }

    public void Start() => _active = true;
    public void Stop() => _active = false;

    public string[] GetCapturedBlocks()
    {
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

        // Script block compilation/invocation events contain the script text in the payload.
        // Event IDs: 4104 (script block compile), 4105 (script block invoke start),
        // 4106 (script block invoke end). The script text is typically payload[2] for
        // compilation events, but we scan all string payloads to be safe.
        try
        {
            for (int i = 0; i < eventData.Payload.Count; i++)
            {
                if (eventData.Payload[i] is string text && text.Length > 30)
                {
                    // Filter out noise: skip our own proxy/helper code and PS engine internals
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
