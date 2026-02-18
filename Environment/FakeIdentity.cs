using System;
using System.Linq;

namespace PsDecode.Environment;

/// <summary>
/// Generates a consistent, randomized Windows machine identity for each sandbox run.
/// All values are derived from a single PRNG so they're internally consistent.
/// Designed to pass common malware anti-sandbox/anti-VM checks.
/// </summary>
public class FakeIdentity
{
    private readonly Random _rng;

    // Machine identity
    public string ComputerName { get; }
    public string UserName { get; }
    public string UserFullName { get; }
    public string Domain { get; }
    public string DnsDomain { get; }

    // Hardware IDs
    public string Uuid { get; }
    public string BiosSerial { get; }
    public string BaseBoardSerial { get; }
    public string DiskSerial { get; }

    // Network
    public string MacAddress { get; }
    public string MacAddressColons { get; }
    public string IpAddress { get; }
    public string Gateway { get; }
    public string SubnetMask { get; }
    public string DnsServer { get; }

    // Hardware specs (realistic Dell Latitude 5520)
    public string ProcessorName { get; }
    public int ProcessorCores { get; }
    public int ProcessorThreads { get; }
    public int RamGB { get; }
    public long RamBytes { get; }
    public string DiskModel { get; }
    public long DiskSizeBytes { get; }
    public long DiskFreeBytes { get; }
    public string GpuName { get; }
    public int ScreenWidth { get; }
    public int ScreenHeight { get; }

    // System
    public int UptimeHours { get; }
    public DateTime LastBootTime { get; }
    public DateTime InstallDate { get; }
    public int ProcessId { get; }

    public FakeIdentity()
    {
        _rng = new Random();

        // Computer name: DESKTOP-XXXXXXX (standard Windows 10 auto-generated format)
        ComputerName = "DESKTOP-" + RandomAlphaNum(7);

        // Realistic user names (first initial + last name, common in corporate environments)
        var userNames = new[]
        {
            ("jthompson", "James Thompson"),
            ("mgarcia", "Maria Garcia"),
            ("dkim", "David Kim"),
            ("sjohnson", "Sarah Johnson"),
            ("rwilliams", "Robert Williams"),
            ("lchen", "Lisa Chen"),
            ("mbrown", "Michael Brown"),
            ("asingh", "Anita Singh"),
            ("jmiller", "John Miller"),
            ("kdavis", "Karen Davis"),
            ("pmartin", "Patrick Martin"),
            ("nwilson", "Nancy Wilson"),
            ("tanderson", "Thomas Anderson"),
            ("jlee", "Jennifer Lee"),
            ("crodriguez", "Carlos Rodriguez"),
        };
        var (user, full) = userNames[_rng.Next(userNames.Length)];
        UserName = user;
        UserFullName = full;

        // Domain (corporate-looking)
        var domains = new[]
        {
            ("ACMECORP", "acmecorp.local"),
            ("CONTOSO", "contoso.local"),
            ("NORTHWIND", "northwind.local"),
            ("FABRIKAM", "fabrikam.local"),
            ("WIDGETCO", "widgetco.local"),
        };
        var (dom, dnsDom) = domains[_rng.Next(domains.Length)];
        Domain = dom;
        DnsDomain = dnsDom;

        // UUID: Dell-style format (4C4C4544-XXXX-XXXX-XXXX-XXXXXXXXXXXX)
        Uuid = $"4C4C4544-{RandomHex(4)}-{RandomHex(4)}-{RandomHex(4)}-{RandomHex(12)}";

        // Serial numbers
        BiosSerial = RandomAlphaNum(7).ToUpper(); // Dell service tags are 7 chars
        BaseBoardSerial = "/" + RandomAlphaNum(7).ToUpper() + "/" + RandomAlphaNum(23).ToUpper() + "/";
        DiskSerial = "S" + RandomAlphaNum(3).ToUpper() + "N" + RandomAlphaNum(1).ToUpper()
                     + _rng.Next(100000, 999999).ToString();

        // MAC address: Dell OUI prefixes (real Dell NICs)
        var dellOuis = new[] { "F8:B4:6A", "D4:BE:D9", "54:BF:64", "B0:83:FE", "74:E6:E2", "18:DB:F2" };
        string oui = dellOuis[_rng.Next(dellOuis.Length)];
        string macSuffix = $"{_rng.Next(256):X2}:{_rng.Next(256):X2}:{_rng.Next(256):X2}";
        MacAddressColons = $"{oui}:{macSuffix}";
        MacAddress = MacAddressColons.Replace(":", "-");

        // Network: corporate 10.x.x.x range
        int octet2 = _rng.Next(1, 254);
        int octet3 = _rng.Next(1, 254);
        int octet4 = _rng.Next(10, 250);
        IpAddress = $"10.{octet2}.{octet3}.{octet4}";
        Gateway = $"10.{octet2}.{octet3}.1";
        SubnetMask = "255.255.255.0";
        DnsServer = $"10.{octet2}.1.10";

        // Processor (realistic corporate laptop choices)
        var cpus = new[]
        {
            ("Intel(R) Core(TM) i7-1185G7 @ 3.00GHz", 4, 8),
            ("Intel(R) Core(TM) i7-1265U @ 1.80GHz", 10, 12),
            ("Intel(R) Core(TM) i5-1245U @ 1.60GHz", 10, 12),
            ("Intel(R) Core(TM) i7-1355U @ 1.70GHz", 10, 12),
            ("Intel(R) Core(TM) i5-1135G7 @ 2.40GHz", 4, 8),
        };
        var (cpu, cores, threads) = cpus[_rng.Next(cpus.Length)];
        ProcessorName = cpu;
        ProcessorCores = cores;
        ProcessorThreads = threads;

        // RAM: 16 or 32 GB
        RamGB = _rng.Next(0, 2) == 0 ? 16 : 32;
        RamBytes = (long)RamGB * 1024 * 1024 * 1024;

        // Disk: NVMe SSD
        var disks = new[]
        {
            ("Samsung PM9A1 NVMe Samsung 512GB", 512110190592L),
            ("WDC PC SN730 SDBPNTY-512G", 512110190592L),
            ("SK hynix BC711 HFM512GD3JX016N", 512110190592L),
            ("KIOXIA KBG50ZNV512G", 512110190592L),
            ("Samsung PM9A1 NVMe Samsung 1024GB", 1024209543168L),
        };
        var (disk, diskSize) = disks[_rng.Next(disks.Length)];
        DiskModel = disk;
        DiskSizeBytes = diskSize;
        // Free space: 30-70% of disk
        DiskFreeBytes = (long)(DiskSizeBytes * (0.3 + _rng.NextDouble() * 0.4));

        // GPU (Intel integrated for corporate laptops)
        var gpus = new[]
        {
            "Intel(R) Iris(R) Xe Graphics",
            "Intel(R) UHD Graphics",
            "Intel(R) Iris(R) Plus Graphics",
        };
        GpuName = gpus[_rng.Next(gpus.Length)];

        // Screen resolution
        var resolutions = new[] { (1920, 1080), (2560, 1440), (1920, 1200), (3840, 2160) };
        var (w, h) = resolutions[_rng.Next(resolutions.Length)];
        ScreenWidth = w;
        ScreenHeight = h;

        // Uptime: 2-14 days (not fresh = suspicious, not years = unrealistic)
        UptimeHours = _rng.Next(48, 336);
        LastBootTime = DateTime.Now.AddHours(-UptimeHours);
        // Install date: 3-18 months ago
        InstallDate = DateTime.Now.AddDays(-_rng.Next(90, 540));

        // Process ID for our "process"
        ProcessId = _rng.Next(2000, 12000);
    }

    private string RandomAlphaNum(int length)
    {
        const string chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        return new string(Enumerable.Range(0, length).Select(_ => chars[_rng.Next(chars.Length)]).ToArray());
    }

    private string RandomHex(int length)
    {
        const string hex = "0123456789ABCDEF";
        return new string(Enumerable.Range(0, length).Select(_ => hex[_rng.Next(hex.Length)]).ToArray());
    }
}
