using System.Text;
using System.Text.Json;

namespace Crypton.PrivEscCheck.Core;

/// <summary>Veri klasörü: CRYPTON_PE_DATA_DIR ya da %LOCALAPPDATA%\CryptonPrivEscCheck. Uygulama yalnızca buraya yazar.</summary>
public static class Storage
{
    public static string DataDir
    {
        get
        {
            var env = Environment.GetEnvironmentVariable("CRYPTON_PE_DATA_DIR");
            var dir = !string.IsNullOrWhiteSpace(env) ? env : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CryptonPrivEscCheck");
            Directory.CreateDirectory(dir);
            return dir;
        }
    }

    public static string BaselinePath => Path.Combine(DataDir, "baseline.json");
    public static string AllowlistPath => Path.Combine(DataDir, "allowlist.json");

    public static ScanResult LoadScan(string path)
    {
        var s = JsonSerializer.Deserialize<ScanResult>(File.ReadAllText(path), Json.Options)
                ?? throw new InvalidDataException("Referans dosyası okunamadı.");
        if (!s.Format.StartsWith("CryptonPrivEscCheck/", StringComparison.Ordinal))
            throw new InvalidDataException("Bu dosya bir Crypton PrivEsc Check referansı değil.");
        return s;
    }

    public static void SaveScan(ScanResult s, string path) => WriteAtomic(path, JsonSerializer.Serialize(s, Json.Options));

    public static Allowlist LoadAllowlist(string? path = null)
    {
        path ??= AllowlistPath;
        try { return File.Exists(path) ? JsonSerializer.Deserialize<Allowlist>(File.ReadAllText(path), Json.Options) ?? new() : new(); }
        catch { return new Allowlist(); }
    }

    public static void SaveAllowlist(Allowlist a, string? path = null) => WriteAtomic(path ?? AllowlistPath, JsonSerializer.Serialize(a, Json.Options));

    private static void WriteAtomic(string path, string text)
    {
        var full = Path.GetFullPath(path);
        Directory.CreateDirectory(Path.GetDirectoryName(full)!);
        var tmp = full + ".tmp";
        File.WriteAllText(tmp, text, new UTF8Encoding(false));
        File.Move(tmp, full, true);
    }
}
