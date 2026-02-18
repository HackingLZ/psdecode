using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Management.Automation;
using System.Management.Automation.Host;
using System.Security;
using PsDecode.Analysis;

namespace PsDecode;

/// <summary>
/// Custom PSHost that intercepts interactive prompts (Read-Host, Get-Credential,
/// PromptForChoice) to prevent hangs and capture credential harvesting attempts.
/// </summary>
public class SandboxPSHost : PSHost
{
    private readonly Guid _instanceId = Guid.NewGuid();
    private readonly SandboxPSHostUserInterface _ui;

    public SandboxPSHost(string outputDir, bool verbose)
    {
        _ui = new SandboxPSHostUserInterface(outputDir, verbose);
    }

    public override CultureInfo CurrentCulture => CultureInfo.InvariantCulture;
    public override CultureInfo CurrentUICulture => CultureInfo.InvariantCulture;
    public override Guid InstanceId => _instanceId;
    public override string Name => "psdecode-sandbox";
    public override PSHostUserInterface UI => _ui;
    public override Version Version => new(2, 0, 0);

    public override void EnterNestedPrompt() { }
    public override void ExitNestedPrompt() { }
    public override void NotifyBeginApplication() { }
    public override void NotifyEndApplication() { }
    public override void SetShouldExit(int exitCode) { }
}

public class SandboxPSHostUserInterface : PSHostUserInterface
{
    private readonly string _outputDir;
    private readonly bool _verbose;
    private readonly SandboxRawUI _rawUI = new();

    public SandboxPSHostUserInterface(string outputDir, bool verbose)
    {
        _outputDir = outputDir;
        _verbose = verbose;
    }

    public override PSHostRawUserInterface RawUI => _rawUI;

    public override string ReadLine()
    {
        if (_verbose)
            Console.Error.WriteLine("PSHost: ReadLine() intercepted — returning empty string");
        return "";
    }

    public override SecureString ReadLineAsSecureString()
    {
        if (_verbose)
            Console.Error.WriteLine("PSHost: ReadLineAsSecureString() intercepted — returning dummy");
        LayerWriter.WriteLayer(
            "Read-Host -AsSecureString intercepted (credential harvesting attempt)",
            content: "[Read-Host -AsSecureString called — returned dummy value]",
            source: "runtime", outDir: _outputDir);
        var ss = new SecureString();
        foreach (char c in "P@ssw0rd123") ss.AppendChar(c);
        ss.MakeReadOnly();
        return ss;
    }

    public override Dictionary<string, PSObject> Prompt(
        string caption, string message, Collection<FieldDescription> descriptions)
    {
        var results = new Dictionary<string, PSObject>();
        var parts = new List<string>();

        if (!string.IsNullOrEmpty(caption)) parts.Add($"Caption: {caption}");
        if (!string.IsNullOrEmpty(message)) parts.Add($"Message: {message}");

        foreach (var field in descriptions)
        {
            parts.Add($"Field: {field.Name} ({field.ParameterTypeName})");

            // Return plausible dummy values based on type
            if (field.ParameterTypeFullName == typeof(SecureString).FullName)
            {
                var ss = new SecureString();
                foreach (char c in "P@ssw0rd123") ss.AppendChar(c);
                ss.MakeReadOnly();
                results[field.Name] = new PSObject(ss);
            }
            else if (field.ParameterTypeFullName == typeof(PSCredential).FullName)
            {
                var ss = new SecureString();
                foreach (char c in "P@ssw0rd123") ss.AppendChar(c);
                ss.MakeReadOnly();
                results[field.Name] = new PSObject(new PSCredential("DESKTOP-SANDBOX\\user", ss));
            }
            else
            {
                results[field.Name] = new PSObject("");
            }
        }

        if (parts.Count > 0)
        {
            LayerWriter.WriteLayer(
                "Interactive prompt intercepted (Prompt)",
                content: string.Join("\n", parts),
                source: "runtime", outDir: _outputDir);
        }

        return results;
    }

    public override PSCredential PromptForCredential(
        string caption, string message, string userName, string targetName)
    {
        var parts = new List<string> { "Get-Credential intercepted" };
        if (!string.IsNullOrEmpty(caption)) parts.Add($"Caption: {caption}");
        if (!string.IsNullOrEmpty(message)) parts.Add($"Message: {message}");
        if (!string.IsNullOrEmpty(userName)) parts.Add($"UserName: {userName}");
        if (!string.IsNullOrEmpty(targetName)) parts.Add($"Target: {targetName}");

        LayerWriter.WriteLayer(
            "Get-Credential intercepted (credential harvesting attempt)",
            content: string.Join("\n", parts),
            source: "runtime", outDir: _outputDir);

        var ss = new SecureString();
        foreach (char c in "P@ssw0rd123") ss.AppendChar(c);
        ss.MakeReadOnly();
        string user = !string.IsNullOrEmpty(userName) ? userName : "DESKTOP-SANDBOX\\user";
        return new PSCredential(user, ss);
    }

    public override PSCredential PromptForCredential(
        string caption, string message, string userName, string targetName,
        PSCredentialTypes allowedCredentialTypes, PSCredentialUIOptions options)
    {
        return PromptForCredential(caption, message, userName, targetName);
    }

    public override int PromptForChoice(
        string caption, string message, Collection<ChoiceDescription> choices, int defaultChoice)
    {
        if (_verbose)
        {
            Console.Error.WriteLine($"PSHost: PromptForChoice intercepted — picking default ({defaultChoice})");
        }
        return defaultChoice >= 0 && defaultChoice < choices.Count ? defaultChoice : 0;
    }

    public override void Write(string value) { }
    public override void Write(ConsoleColor foregroundColor, ConsoleColor backgroundColor, string value) { }
    public override void WriteDebugLine(string message) { }
    public override void WriteErrorLine(string value) { }
    public override void WriteInformation(InformationRecord record) { }
    public override void WriteLine(string value) { }
    public override void WriteProgress(long sourceId, ProgressRecord record) { }
    public override void WriteVerboseLine(string message) { }
    public override void WriteWarningLine(string message) { }
}

public class SandboxRawUI : PSHostRawUserInterface
{
    public override ConsoleColor BackgroundColor { get; set; } = ConsoleColor.Black;
    public override Size BufferSize { get; set; } = new(120, 50);
    public override Coordinates CursorPosition { get; set; } = new(0, 0);
    public override int CursorSize { get; set; } = 1;
    public override ConsoleColor ForegroundColor { get; set; } = ConsoleColor.White;
    public override bool KeyAvailable => false;
    public override Size MaxPhysicalWindowSize => new(120, 50);
    public override Size MaxWindowSize => new(120, 50);
    public override Coordinates WindowPosition { get; set; } = new(0, 0);
    public override Size WindowSize { get; set; } = new(120, 50);
    public override string WindowTitle { get; set; } = "psdecode-sandbox";

    public override void FlushInputBuffer() { }
    public override BufferCell[,] GetBufferContents(Rectangle rectangle) => new BufferCell[0, 0];
    public override KeyInfo ReadKey(ReadKeyOptions options) => new(0x20, ' ', ControlKeyStates.NumLockOn, true);
    public override void ScrollBufferContents(Rectangle source, Coordinates destination, Rectangle clip, BufferCell fill) { }
    public override void SetBufferContents(Coordinates origin, BufferCell[,] contents) { }
    public override void SetBufferContents(Rectangle rectangle, BufferCell fill) { }
}
