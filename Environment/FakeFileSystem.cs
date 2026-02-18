using System.IO;

namespace PsDecode.Environment;

/// <summary>
/// Creates the fake Windows directory tree under fakeRoot for Linux compatibility.
/// Includes browser profiles, credential stores, Office paths, and common directories
/// that malware checks for to detect sandboxes (empty filesystem = sandbox indicator).
/// </summary>
public static class FakeFileSystem
{
    /// <summary>
    /// Build the directory list using the username from FakeIdentity.
    /// </summary>
    private static string[] GetDirectories(FakeIdentity id)
    {
        string u = id.UserName;
        return new[]
        {
            // Windows core
            @"Windows\System32\WindowsPowerShell\v1.0",
            @"Windows\System32\config",
            @"Windows\System32\drivers",
            @"Windows\System32\wbem",
            @"Windows\system32",
            @"Windows\Temp",
            @"Windows\Prefetch",
            @"Windows\Microsoft.NET\Framework64\v4.0.30319",
            @"Windows\SoftwareDistribution",

            // User profile
            $@"Users\{u}\AppData\Local\Temp",
            $@"Users\{u}\AppData\Local\Microsoft\Edge\User Data\Default",
            $@"Users\{u}\AppData\Local\Google\Chrome\User Data\Default",
            $@"Users\{u}\AppData\Local\Mozilla\Firefox\Profiles",
            $@"Users\{u}\AppData\Local\Microsoft\Windows\INetCache",
            $@"Users\{u}\AppData\Local\Microsoft\Windows\History",
            $@"Users\{u}\AppData\Local\Microsoft\Windows\Explorer",
            $@"Users\{u}\AppData\Local\Microsoft\Credentials",
            $@"Users\{u}\AppData\Local\Microsoft\Vault",
            $@"Users\{u}\AppData\Local\Packages",
            $@"Users\{u}\AppData\Roaming\Microsoft\Windows\Recent",
            $@"Users\{u}\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
            $@"Users\{u}\AppData\Roaming\Microsoft\Credentials",
            $@"Users\{u}\AppData\Roaming\Mozilla\Firefox\Profiles",
            $@"Users\{u}\Desktop",
            $@"Users\{u}\Documents",
            $@"Users\{u}\Downloads",
            $@"Users\{u}\Pictures",
            $@"Users\{u}\Music",
            $@"Users\{u}\Videos",
            $@"Users\{u}\Favorites",
            $@"Users\{u}\Links",
            $@"Users\{u}\Contacts",
            $@"Users\{u}\Searches",
            $@"Users\{u}\OneDrive",

            // Public profile
            @"Users\Public\Desktop",
            @"Users\Public\Documents",

            // Program directories
            @"ProgramData\Microsoft\Windows Defender",
            @"ProgramData\Microsoft\Windows\Start Menu\Programs",
            @"Program Files\Microsoft Office\root\Office16",
            @"Program Files\Microsoft OneDrive",
            @"Program Files\Windows Defender",
            @"Program Files\Common Files",
            @"Program Files\dotnet",
            @"Program Files (x86)\Microsoft\Edge\Application",
            @"Program Files (x86)\Common Files",
        };
    }

    /// <summary>
    /// Dummy files to create — makes the filesystem look lived-in.
    /// Malware checks for empty Desktop, empty Documents, no browser data, etc.
    /// </summary>
    private static (string path, string content)[] GetDummyFiles(FakeIdentity id)
    {
        string u = id.UserName;
        return new (string, string)[]
        {
            // Desktop shortcuts (empty .lnk stubs — just need to exist)
            ($@"Users\{u}\Desktop\Microsoft Edge.lnk", ""),
            ($@"Users\{u}\Desktop\Microsoft Outlook.lnk", ""),

            // Documents (realistic office worker)
            ($@"Users\{u}\Documents\desktop.ini", "[.ShellClassInfo]\nLocalizedResourceName=@%SystemRoot%\\system32\\shell32.dll,-21770"),

            // Browser cookies/history databases (empty files — just need to exist)
            ($@"Users\{u}\AppData\Local\Google\Chrome\User Data\Default\Cookies", ""),
            ($@"Users\{u}\AppData\Local\Google\Chrome\User Data\Default\History", ""),
            ($@"Users\{u}\AppData\Local\Google\Chrome\User Data\Default\Login Data", ""),
            ($@"Users\{u}\AppData\Local\Microsoft\Edge\User Data\Default\Cookies", ""),
            ($@"Users\{u}\AppData\Local\Microsoft\Edge\User Data\Default\History", ""),

            // Firefox profile marker
            ($@"Users\{u}\AppData\Roaming\Mozilla\Firefox\Profiles\profiles.ini", "[General]\nStartWithLastProfile=1\n\n[Profile0]\nName=default-release\nIsRelative=1\nPath=Profiles/abc123.default-release"),

            // Recent files (makes machine look used)
            ($@"Users\{u}\AppData\Roaming\Microsoft\Windows\Recent\desktop.ini", "[.ShellClassInfo]\nLocalizedResourceName=@%SystemRoot%\\system32\\shell32.dll,-21801"),

            // Credential store markers (empty — malware checks for existence)
            ($@"Users\{u}\AppData\Local\Microsoft\Credentials\DFBE70A7E5CC19A398EBF1B96859CE5D", ""),
            ($@"Users\{u}\AppData\Roaming\Microsoft\Credentials\84F1CAEEBF466550F4967858F9353FB4", ""),

            // Windows Defender exclusions (makes it look like Defender is running)
            (@"ProgramData\Microsoft\Windows Defender\Platform.ini", "[Platform]\nVersion=4.18.23110.3"),
        };
    }

    public static void CreateFakeRoot(string fakeRoot, FakeIdentity id)
    {
        foreach (var dir in GetDirectories(id))
        {
            string full = Path.Combine(fakeRoot, dir);
            if (!Directory.Exists(full))
                Directory.CreateDirectory(full);
        }

        foreach (var (relativePath, content) in GetDummyFiles(id))
        {
            string full = Path.Combine(fakeRoot, relativePath);
            string? dir = Path.GetDirectoryName(full);
            if (dir != null && !Directory.Exists(dir))
                Directory.CreateDirectory(dir);
            if (!File.Exists(full))
                File.WriteAllText(full, content);
        }
    }
}
