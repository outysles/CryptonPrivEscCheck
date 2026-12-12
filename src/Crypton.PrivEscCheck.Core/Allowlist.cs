namespace Crypton.PrivEscCheck.Core;

/// <summary>İzin listesi kuralı: kural kimliği ve/veya hedef öneki. İkisi de boşsa hiçbir şeyle eşleşmez.</summary>
public sealed class AllowRule
{
    /// <summary>Boş veya "*" = tüm kurallar.</summary>
    public string RuleId { get; set; } = "";
    /// <summary>Boş = tüm hedefler; klasör sınırında önek eşleşmesi, %DEĞİŞKEN% genişletilir.</summary>
    public string Target { get; set; } = "";
    public string? Note { get; set; }
}

public sealed class Allowlist
{
    public List<AllowRule> Rules { get; set; } = new();

    public bool Hides(Finding f) => Rules.Any(r => Matches(r, f));

    public static bool Matches(AllowRule r, Finding f)
    {
        var id = r.RuleId.Trim();
        var target = Environment.ExpandEnvironmentVariables(r.Target.Trim());
        var anyId = id.Length == 0 || id == "*";
        if (anyId && target.Length == 0) return false;
        if (!anyId && !string.Equals(id, f.RuleId, StringComparison.OrdinalIgnoreCase)) return false;
        return target.Length == 0 || Under(f.Target, target);
    }

    /// <summary>"C:\Program Files" öneki "C:\Program Files Evil\x.exe" ile eşleşmez.</summary>
    private static bool Under(string value, string prefix)
    {
        if (!value.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return false;
        return prefix.EndsWith('\\') || value.Length == prefix.Length || value[prefix.Length] is '\\' or ' ';
    }
}
