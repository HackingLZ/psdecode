using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace PsDecode.Analysis;

/// <summary>
/// MITRE ATT&amp;CK behavior tagging engine. Applies precompiled regex rules to layer
/// descriptions and content, writing tags back into meta.json files.
/// </summary>
public static class MitreTagging
{
    private static readonly Rule[] Rules = BuildRules();

    public static void TagLayers(string outDir)
    {
        var metaFiles = Directory.GetFiles(outDir, "*.meta.json");
        if (metaFiles.Length == 0) return;

        foreach (var metaFile in metaFiles)
        {
            try
            {
                string metaRaw = File.ReadAllText(metaFile);
                if (string.IsNullOrWhiteSpace(metaRaw)) continue;

                var metaNode = JsonNode.Parse(metaRaw);
                if (metaNode == null) continue;

                int layerNum = metaNode["layer"]?.GetValue<int>() ?? 0;
                string desc = metaNode["description"]?.GetValue<string>() ?? "";

                // Read corresponding layer content
                string contentFile = Path.Combine(outDir, $"layer_{layerNum}.txt");
                if (!File.Exists(contentFile))
                    contentFile = Path.Combine(outDir, $"layer_{layerNum}.bin");

                string content = "";
                if (File.Exists(contentFile))
                {
                    try { content = File.ReadAllText(contentFile); } catch { }
                }

                var tags = new List<JsonObject>();
                var seenIds = new HashSet<string>();

                foreach (var rule in Rules)
                {
                    bool matched = rule.Target switch
                    {
                        MatchTarget.Desc => rule.CompiledPattern.IsMatch(desc),
                        MatchTarget.Content => rule.CompiledPattern.IsMatch(content),
                        _ => rule.CompiledPattern.IsMatch(desc) || rule.CompiledPattern.IsMatch(content)
                    };

                    if (matched && seenIds.Add(rule.Id))
                    {
                        tags.Add(new JsonObject
                        {
                            ["id"] = rule.Id,
                            ["tactic"] = rule.Tactic,
                            ["name"] = rule.Name
                        });
                    }
                }

                if (tags.Count > 0)
                {
                    var tagsArray = new JsonArray();
                    foreach (var t in tags) tagsArray.Add(t);
                    metaNode["tags"] = tagsArray;
                    File.WriteAllText(metaFile, metaNode.ToJsonString(new JsonSerializerOptions { WriteIndented = false }));
                }
            }
            catch { continue; }
        }
    }

    private enum MatchTarget { Desc, Content, Both }

    private class Rule
    {
        public Regex CompiledPattern { get; init; } = null!;
        public string Id { get; init; } = "";
        public string Tactic { get; init; } = "";
        public string Name { get; init; } = "";
        public MatchTarget Target { get; init; }
    }

    private static Rule[] BuildRules()
    {
        var defs = new (string pattern, string id, string tactic, string name, MatchTarget target)[]
        {
            // === Execution (TA0002) ===
            (@"(?i)IEX intercepted|Invoke-Expression", "T1059.001", "Execution", "PowerShell", MatchTarget.Desc),
            (@"(?i)Invoke-Command.*ScriptBlock", "T1059.001", "Execution", "PowerShell", MatchTarget.Desc),
            (@"(?i)Start-Process intercepted.*LOLBin", "T1059", "Execution", "Command and Scripting Interpreter", MatchTarget.Desc),
            (@"(?i)Nested.*-Command|-EncodedCommand", "T1059.001", "Execution", "PowerShell", MatchTarget.Desc),
            (@"(?i)cmd.*intercepted|cmd\.exe\s+/c", "T1059.003", "Execution", "Windows Command Shell", MatchTarget.Both),
            (@"(?i)mshta|vbscript:Execute", "T1218.005", "Execution", "Mshta", MatchTarget.Both),
            (@"(?i)\bwscript\b|\bcscript\b", "T1059.005", "Execution", "Visual Basic", MatchTarget.Both),
            (@"(?i)\brundll32\b", "T1218.011", "Execution", "Rundll32", MatchTarget.Both),
            (@"(?i)\bregsvr32\b", "T1218.010", "Execution", "Regsvr32", MatchTarget.Both),
            (@"(?i)WMI.*Create|Invoke-WmiMethod|Invoke-CimMethod", "T1047", "Execution", "WMI", MatchTarget.Both),
            (@"(?i)schtasks\s*/create|schtasks\.exe\s*/create", "T1053.005", "Execution", "Scheduled Task", MatchTarget.Both),
            (@"(?i)Add-Type.*TypeDefinition|DllImport", "T1059.001", "Execution", "PowerShell (.NET Interop)", MatchTarget.Both),
            (@"(?i)Start-Process intercepted", "T1059", "Execution", "Command and Scripting Interpreter", MatchTarget.Desc),
            (@"(?i)\[scriptblock\]::Create", "T1059.001", "Execution", "PowerShell", MatchTarget.Content),
            (@"(?i)powershell\.exe|pwsh\.exe", "T1059.001", "Execution", "PowerShell", MatchTarget.Content),

            // === Defense Evasion (TA0005) ===
            (@"(?i)Defender evasion|Set-MpPreference|Add-MpPreference", "T1562.001", "Defense Evasion", "Disable or Modify Tools", MatchTarget.Both),
            (@"(?i)DisableRealtimeMonitoring", "T1562.001", "Defense Evasion", "Disable or Modify Tools", MatchTarget.Both),
            (@"(?i)ExclusionPath|ExclusionExtension|ExclusionProcess", "T1562.001", "Defense Evasion", "Disable or Modify Tools", MatchTarget.Both),
            (@"(?i)amsiInitFailed|AmsiUtils|amsiContext", "T1562.001", "Defense Evasion", "AMSI Bypass", MatchTarget.Both),
            (@"(?i)EtwEventWrite", "T1562.001", "Defense Evasion", "ETW Bypass", MatchTarget.Both),
            (@"(?i)decoded base64|FromBase64String|AST:.*base64", "T1140", "Defense Evasion", "Deobfuscate/Decode Files or Information", MatchTarget.Both),
            (@"(?i)decoded hex|hex string decoded|hex-encoded", "T1140", "Defense Evasion", "Deobfuscate/Decode Files or Information", MatchTarget.Both),
            (@"(?i)Gzip|Deflate|IO\.Compression|DeflateStream|GZipStream", "T1140", "Defense Evasion", "Deobfuscate/Decode Files or Information", MatchTarget.Both),
            (@"(?i)-WindowStyle\s+Hidden|-w\s+hidden|-w\s+1", "T1564.003", "Defense Evasion", "Hidden Window", MatchTarget.Both),
            (@"(?i)attrib\s+\+h|attrib\s+\+s", "T1564.001", "Defense Evasion", "Hidden Files and Directories", MatchTarget.Both),
            (@"(?i)certutil.*-decode|certutil.*-urlcache", "T1218.004", "Defense Evasion", "Certutil", MatchTarget.Both),
            (@"(?i)\bbitsadmin\b", "T1218", "Defense Evasion", "System Binary Proxy Execution", MatchTarget.Both),
            (@"(?i)Set-ExecutionPolicy\s+Bypass|Set-ExecutionPolicy\s+Unrestricted", "T1562.001", "Defense Evasion", "Disable or Modify Tools", MatchTarget.Both),
            (@"(?i)Unblock-File", "T1553.005", "Defense Evasion", "Mark-of-the-Web Bypass", MatchTarget.Both),
            (@"(?i)-replace.*-join.*\[char\]|\[char\]\s*\d", "T1027", "Defense Evasion", "Obfuscated Files or Information", MatchTarget.Content),
            (@"(?i)resolved \[char\]|char join sequence", "T1027", "Defense Evasion", "Obfuscated Files or Information", MatchTarget.Desc),
            (@"(?i)string\.Replace|\.replace\(|format expression", "T1027", "Defense Evasion", "Obfuscated Files or Information", MatchTarget.Desc),
            (@"(?i)Clear-EventLog|wevtutil\s+cl", "T1070.001", "Defense Evasion", "Clear Windows Event Logs", MatchTarget.Both),
            (@"(?i)Remove-EventLog", "T1070.001", "Defense Evasion", "Clear Windows Event Logs", MatchTarget.Both),

            // === Persistence (TA0003) ===
            (@"(?i)CurrentVersion\\Run|CurrentVersion\\\\Run", "T1547.001", "Persistence", "Registry Run Keys / Startup Folder", MatchTarget.Both),
            (@"(?i)Startup.*folder|User Shell Folders.*Startup|Shell Folders.*Startup", "T1547.001", "Persistence", "Registry Run Keys / Startup Folder", MatchTarget.Both),
            (@"(?i)schtasks\s*/create|SchTasks|Register-ScheduledTask", "T1053.005", "Persistence", "Scheduled Task", MatchTarget.Both),
            (@"(?i)New-LocalUser|net\s+user\s+.*/add", "T1136.001", "Persistence", "Local Account", MatchTarget.Both),
            (@"(?i)Add-LocalGroupMember|net\s+localgroup.*admin", "T1098", "Persistence", "Account Manipulation", MatchTarget.Both),
            (@"(?i)Winlogon|SpecialAccounts\\\\UserList|SpecialAccounts\\UserList", "T1547.004", "Persistence", "Winlogon Helper DLL", MatchTarget.Both),
            (@"(?i)Set-ItemProperty.*\\Run\b", "T1547.001", "Persistence", "Registry Run Keys / Startup Folder", MatchTarget.Both),
            (@"(?i)\\Services\\|New-Service|sc\s+create", "T1543.003", "Persistence", "Windows Service", MatchTarget.Both),
            (@"(?i)\bStartup\b.*\.lnk|\bStartup\b.*\.bat|\bStartup\b.*\.vbs", "T1547.001", "Persistence", "Registry Run Keys / Startup Folder", MatchTarget.Both),
            (@"(?i)HKCU.*\\Environment|HKLM.*\\Environment", "T1547.001", "Persistence", "Registry Run Keys / Startup Folder", MatchTarget.Both),
            (@"(?i)\[Environment\]::SetEnvironmentVariable", "T1547.001", "Persistence", "Registry Run Keys / Startup Folder", MatchTarget.Both),

            // === Credential Access (TA0006) ===
            (@"(?i)SecureString.*decrypted|ConvertTo-SecureString|AsPlainText", "T1555", "Credential Access", "Credentials from Password Stores", MatchTarget.Both),
            (@"(?i)Mimikatz|sekurlsa|lsadump|kerberos::list", "T1003.001", "Credential Access", "LSASS Memory", MatchTarget.Both),
            (@"(?i)SecureStringToBSTR|PtrToStringAuto", "T1555", "Credential Access", "Credentials from Password Stores", MatchTarget.Both),
            (@"(?i)Get-Credential|CredentialManager", "T1555", "Credential Access", "Credentials from Password Stores", MatchTarget.Both),
            (@"(?i)dpapi|ProtectedData|Unprotect", "T1555.004", "Credential Access", "Windows Credential Manager", MatchTarget.Content),

            // === Command and Control (TA0011) ===
            (@"(?i)Web request intercepted|DownloadString|DownloadFile|Invoke-WebRequest|Invoke-RestMethod", "T1071.001", "Command and Control", "Web Protocols", MatchTarget.Both),
            (@"https?://", "T1071.001", "Command and Control", "Web Protocols", MatchTarget.Content),
            (@"(?i)XMLHTTP|ServerXmlHttp|WebClient", "T1071.001", "Command and Control", "Web Protocols", MatchTarget.Both),
            (@"(?i)\birm\b|\biwr\b|\bcurl\b|\bwget\b", "T1105", "Command and Control", "Ingress Tool Transfer", MatchTarget.Content),
            (@"(?i)BitsTransfer|Start-BitsTransfer", "T1105", "Command and Control", "Ingress Tool Transfer", MatchTarget.Both),
            (@"(?i)Resolve-DnsName|nslookup", "T1071.004", "Command and Control", "DNS", MatchTarget.Both),
            (@"(?i)\.onion[""/']|tor2web|\.i2p[""/']", "T1090.003", "Command and Control", "Multi-hop Proxy", MatchTarget.Content),
            (@"(?i)Invoke-WebRequest.*-UseBasicParsing.*-Uri|Net\.Sockets\.TcpClient", "T1095", "Command and Control", "Non-Application Layer Protocol", MatchTarget.Content),

            // === Discovery (TA0007) ===
            (@"(?i)Win32_OperatingSystem|Win32_ComputerSystem", "T1082", "Discovery", "System Information Discovery", MatchTarget.Both),
            (@"(?i)Win32_VideoController", "T1082", "Discovery", "System Information Discovery", MatchTarget.Both),
            (@"(?i)IsInRole.*Administrator|WindowsPrincipal", "T1033", "Discovery", "System Owner/User Discovery", MatchTarget.Both),
            (@"(?i)Get-Process.*intercepted", "T1057", "Discovery", "Process Discovery", MatchTarget.Desc),
            (@"(?i)AntiVirusProduct", "T1518.001", "Discovery", "Security Software Discovery", MatchTarget.Both),
            (@"(?i)Get-ADComputer|Get-ADUser|Get-ADGroup", "T1018", "Discovery", "Remote System Discovery", MatchTarget.Both),
            (@"(?i)nltest|dsquery|Get-DomainController", "T1018", "Discovery", "Remote System Discovery", MatchTarget.Both),
            (@"(?i)Win32_BIOS|Win32_DiskDrive|Win32_BaseBoard", "T1497.001", "Discovery", "System Checks (VM Detection)", MatchTarget.Both),
            (@"(?i)Get-NetIPAddress|ipconfig|Get-NetAdapter", "T1016", "Discovery", "System Network Configuration Discovery", MatchTarget.Both),
            (@"(?i)Test-Connection|Test-NetConnection|ping\s", "T1018", "Discovery", "Remote System Discovery", MatchTarget.Both),

            // === Lateral Movement (TA0008) ===
            (@"(?i)Enter-PSSession|New-PSSession|Invoke-Command.*-ComputerName", "T1021.006", "Lateral Movement", "Windows Remote Management", MatchTarget.Both),
            (@"(?i)Copy-Item.*-ToSession|Copy-Item.*\\\\", "T1570", "Lateral Movement", "Lateral Tool Transfer", MatchTarget.Both),

            // === Collection (TA0009) ===
            (@"(?i)Get-Clipboard|ClipboardText", "T1115", "Collection", "Clipboard Data", MatchTarget.Both),
            (@"(?i)Compress-Archive|\[IO\.Compression\.ZipFile\]", "T1560.001", "Collection", "Archive via Utility", MatchTarget.Both),
            (@"(?i)Get-ChildItem.*-Recurse.*\.(doc|xls|pdf|ppt)", "T1005", "Collection", "Data from Local System", MatchTarget.Content),

            // === Impact (TA0040) ===
            (@"(?i)Stop-Process|taskkill|\.Kill\(\)", "T1489", "Impact", "Service Stop", MatchTarget.Both),
            (@"(?i)Remove-Item.*-Recurse|del\s+/f\s+/q|rmdir\s+/s", "T1485", "Impact", "Data Destruction", MatchTarget.Both),
            (@"(?i)cipher\s+/w|Format-Volume", "T1561.001", "Impact", "Disk Wipe", MatchTarget.Both),

            // === Exfiltration (TA0010) ===
            (@"(?i)Invoke-WebRequest.*-Method\s+Post|UploadString|UploadFile", "T1041", "Exfiltration", "Exfiltration Over C2 Channel", MatchTarget.Both),
            (@"(?i)Send-MailMessage|SmtpClient", "T1048.002", "Exfiltration", "Exfiltration Over Asymmetric Encrypted Non-C2 Protocol", MatchTarget.Both),

            // === Process Injection / Shellcode ===
            (@"(?i)VirtualAlloc|VirtualProtect|CreateThread", "T1055", "Defense Evasion", "Process Injection", MatchTarget.Both),
            (@"(?i)\[System\.Runtime\.InteropServices\.Marshal\]::Copy", "T1055", "Defense Evasion", "Process Injection", MatchTarget.Both),
            (@"(?i)shellcode|NOP sled|Marshal::Copy", "T1055", "Defense Evasion", "Process Injection", MatchTarget.Both),
            (@"(?i)\[Reflection\.Assembly\]::Load|\[System\.Reflection\.Assembly\]::Load", "T1620", "Defense Evasion", "Reflective Code Loading", MatchTarget.Both),
            (@"(?i)Assembly\.Load|LoadFrom|LoadFile", "T1620", "Defense Evasion", "Reflective Code Loading", MatchTarget.Both),

            // === File write / drop indicators ===
            (@"(?i)File write intercepted|Out-File intercepted|Copy-Item intercepted", "T1105", "Command and Control", "Ingress Tool Transfer", MatchTarget.Desc),
            (@"(?i)Set-Content|Add-Content|\[IO\.File\]::WriteAllBytes", "T1105", "Command and Control", "Ingress Tool Transfer", MatchTarget.Content),

            // === WMI Persistence (captured by new Set-WmiInstance/Register-WmiEvent hooks) ===
            (@"(?i)Set-WmiInstance.*__EventFilter|__EventFilter", "T1546.003", "Persistence", "WMI Event Subscription", MatchTarget.Both),
            (@"(?i)Set-WmiInstance.*CommandLineEventConsumer|CommandLineEventConsumer", "T1546.003", "Persistence", "WMI Event Subscription", MatchTarget.Both),
            (@"(?i)Set-WmiInstance.*__FilterToConsumerBinding|__FilterToConsumerBinding", "T1546.003", "Persistence", "WMI Event Subscription", MatchTarget.Both),
            (@"(?i)Register-WmiEvent intercepted", "T1546.003", "Persistence", "WMI Event Subscription", MatchTarget.Desc),

            // === Network Recon / Lateral Movement ===
            (@"(?i)Get-NetNeighbor|arp\s+-a", "T1018", "Discovery", "Remote System Discovery", MatchTarget.Both),
            (@"(?i)\[wmiclass\].*Win32_Process|Win32_Process\.Create", "T1047", "Execution", "WMI", MatchTarget.Both),

            // === Additional Discovery ===
            (@"(?i)Get-Service.*intercepted", "T1007", "Discovery", "System Service Discovery", MatchTarget.Desc),
            (@"(?i)Get-LocalUser|Get-LocalGroup|net\s+user\b|whoami", "T1087.001", "Discovery", "Local Account Discovery", MatchTarget.Both),
            (@"(?i)Get-ScheduledTask|schtasks\s+/query", "T1007", "Discovery", "System Service Discovery", MatchTarget.Both),
            (@"(?i)Get-HotFix|Win32_QuickFixEngineering", "T1082", "Discovery", "System Information Discovery", MatchTarget.Both),
            (@"(?i)Get-PhysicalDisk", "T1497.001", "Discovery", "System Checks (VM Detection)", MatchTarget.Both),

            // === UAC Bypass / Privilege Escalation ===
            (@"(?i)ms-settings.*Shell.*Open.*command|fodhelper|computerdefaults", "T1548.002", "Privilege Escalation", "Bypass User Account Control", MatchTarget.Both),
            (@"(?i)DelegateExecute", "T1548.002", "Privilege Escalation", "Bypass User Account Control", MatchTarget.Both),

            // === Credential Access ===
            (@"(?i)NetworkCredential.*Password|Net\.NetworkCredential", "T1555", "Credential Access", "Credentials from Password Stores", MatchTarget.Both),
            (@"(?i)Microsoft\\\\Credentials|Microsoft\\\\Vault", "T1555.004", "Credential Access", "Windows Credential Manager", MatchTarget.Both),
            (@"(?i)Login Data|Cookies.*Chrome|Cookies.*Edge|key3\.db|logins\.json", "T1539", "Credential Access", "Steal Web Session Cookie", MatchTarget.Both),

            // === Anti-Analysis / Sandbox Evasion ===
            (@"(?i)Win32_Battery|BatteryStatus", "T1497.001", "Discovery", "System Checks (VM Detection)", MatchTarget.Both),
            (@"(?i)Win32_SystemEnclosure.*ChassisType", "T1497.001", "Discovery", "System Checks (VM Detection)", MatchTarget.Both),
            (@"(?i)MSAcpi_ThermalZoneTemperature", "T1497.001", "Discovery", "System Checks (VM Detection)", MatchTarget.Both),
            (@"(?i)VBoxService|VMwareService|vmtoolsd|VGAuth", "T1497.001", "Discovery", "System Checks (VM Detection)", MatchTarget.Both),
            (@"(?i)00:0[5C]:29|00:50:56|08:00:27|00:1C:42|00:15:5D", "T1497.001", "Discovery", "System Checks (VM Detection)", MatchTarget.Both),

            // === Data Staging / Encryption ===
            (@"(?i)discord\.com/api/webhooks|hooks\.slack\.com", "T1567.004", "Exfiltration", "Exfiltration Over Webhook", MatchTarget.Both),
            (@"(?i)telegram\.org/bot|api\.telegram", "T1567", "Exfiltration", "Exfiltration Over Web Service", MatchTarget.Both),
            (@"(?i)pastebin\.com|paste\.ee|hastebin|ghostbin", "T1567", "Exfiltration", "Exfiltration Over Web Service", MatchTarget.Both),

            // === CLM Bypass / PowerShell Downgrade ===
            (@"(?i)__PSLockdownPolicy|FullLanguage|ConstrainedLanguage", "T1562.001", "Defense Evasion", "CLM Bypass", MatchTarget.Both),
            (@"(?i)powershell.*-(?:V|Version)\s*2|pwsh.*-Version\s*2", "T1059.001", "Defense Evasion", "PowerShell Downgrade Attack", MatchTarget.Both),
            (@"(?i)\[Ref\]\.Assembly\.GetType.*NonPublic|GetField.*NonPublic.*amsi", "T1562.001", "Defense Evasion", "AMSI Bypass (Reflection)", MatchTarget.Both),
            (@"(?i)AmsiScanBuffer|amsiContext|AmsiOpenSession", "T1562.001", "Defense Evasion", "AMSI Bypass (Memory Patch)", MatchTarget.Both),
            (@"(?i)System\.Management\.Automation\.AmsiUtils", "T1562.001", "Defense Evasion", "AMSI Bypass (AmsiUtils)", MatchTarget.Both),
            (@"(?i)Add-Type.*-MemberDefinition.*VirtualProtect.*AmsiScan", "T1562.001", "Defense Evasion", "AMSI Bypass (P/Invoke)", MatchTarget.Both),
            (@"(?i)ScriptBlock\.CheckRestrictedLanguage|LanguageMode", "T1562.001", "Defense Evasion", "CLM Bypass", MatchTarget.Both),

            // === Registry modification via reg.exe ===
            (@"(?i)\breg\s+add\b.*\\Run\b", "T1547.001", "Persistence", "Registry Run Keys / Startup Folder", MatchTarget.Both),
            (@"(?i)\breg\s+add\b.*RunAsPPL", "T1003", "Credential Access", "OS Credential Dumping", MatchTarget.Both),
            (@"(?i)\breg\s+add\b.*ProtectionMode", "T1562.001", "Defense Evasion", "Disable or Modify Tools", MatchTarget.Both),
            (@"(?i)\breg\s+add\b.*Session Manager|SafeDllSearchMode", "T1574", "Defense Evasion", "Hijack Execution Flow", MatchTarget.Both),
            (@"(?i)\breg\s+add\b.*\\Lsa\b", "T1003", "Credential Access", "OS Credential Dumping", MatchTarget.Both),
            (@"(?i)Script host intercepted:\s*reg\b", "T1112", "Defense Evasion", "Modify Registry", MatchTarget.Desc),

            // === Obfuscation Techniques ===
            (@"(?i)\[char\]::ConvertFromUtf32", "T1027", "Defense Evasion", "Obfuscated Files or Information", MatchTarget.Content),
            (@"(?i)-split.*ForEach.*\[char\]|-split.*%\s*\{\s*\[char\]", "T1027", "Defense Evasion", "Obfuscated Files or Information", MatchTarget.Content),
            (@"(?i)\$env:\w+\[\d+(?:,\d+)*\]", "T1027", "Defense Evasion", "Obfuscated Files or Information (Env Slicing)", MatchTarget.Content),
            (@"(?i)-bxor\s+\d+|-bxor\s+0x[0-9A-Fa-f]+", "T1027", "Defense Evasion", "Obfuscated Files or Information (XOR)", MatchTarget.Content),
            (@"(?i)\[type\]\s*['""]System\.", "T1027", "Defense Evasion", "Obfuscated Files or Information (Type Accelerator)", MatchTarget.Content),
        };

        return defs.Select(d => new Rule
        {
            CompiledPattern = new Regex(d.pattern, RegexOptions.Compiled),
            Id = d.id,
            Tactic = d.tactic,
            Name = d.name,
            Target = d.target
        }).ToArray();
    }
}
