using System.Text.Json.Serialization;

namespace Crypton.PrivEscCheck.Core;

public enum Severity { Info = 0, Low = 1, Medium = 2, High = 3 }

public enum SignatureStatus { NotChecked, Valid, ValidCatalog, Unsigned, Invalid }

public static class Categories
{
    public const string Service = "Hizmet";
    public const string Registry = "Kayıt Defteri";
    public const string Path = "PATH / DLL";
    public const string Task = "Zamanlanmış Görev";
    public const string Token = "Belirteç Ayrıcalığı";
    public const string Credential = "Kimlik Bilgisi";
    public const string Hardening = "Sıkılaştırma";
    public const string Startup = "Başlangıç Klasörü";

    public static readonly string[] All = { Service, Registry, Path, Task, Token, Credential, Hardening, Startup };
}

public static class SeverityText
{
    public static string Tr(this Severity s) => s switch
    {
        Severity.High => "Yüksek",
        Severity.Medium => "Orta",
        Severity.Low => "Düşük",
        _ => "Bilgi",
    };
}

public sealed class Finding
{
    public string RuleId { get; set; } = "";
    public string Title { get; set; } = "";
    public string Category { get; set; } = "";
    public Severity Severity { get; set; }
    /// <summary>Dosya, klasör, kayıt defteri anahtarı, hizmet veya ayrıcalık adı.</summary>
    public string Target { get; set; } = "";
    /// <summary>Gözlenen kanıt (ör. hangi SID hangi hakka sahip). Parola değerleri asla yazılmaz.</summary>
    public string Evidence { get; set; } = "";
    /// <summary>İlgili hizmet/görevin çalıştığı hesap.</summary>
    public string? Account { get; set; }
    public string Rationale { get; set; } = "";
    public string Remediation { get; set; } = "";
    public string? Mitre { get; set; }
    public string? Signature { get; set; }
    /// <summary>İmza denetimi için ikili dosya yolu (varsa).</summary>
    public string? BinaryPath { get; set; }

    [JsonIgnore] public string Key => RuleId + "|" + Target.ToLowerInvariant();
    [JsonIgnore] public string SeverityText => Severity.Tr();
}

public sealed class ScanResult
{
    public string Format { get; set; } = "CryptonPrivEscCheck/1";
    public string Machine { get; set; } = "";
    public string User { get; set; } = "";
    public bool Elevated { get; set; }
    public DateTime TakenAt { get; set; }
    public string ToolVersion { get; set; } = "";
    public List<Finding> Findings { get; set; } = new();
    public List<string> Warnings { get; set; } = new();
}
