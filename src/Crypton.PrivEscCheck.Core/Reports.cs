using System.Net;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Crypton.PrivEscCheck.Core;

public sealed class ReportData
{
    public ScanResult Scan { get; init; } = null!;
    public string? BaselineName { get; init; }
    public List<Finding> Items { get; init; } = new();
}

public static class Json
{
    public static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        Converters = { new JsonStringEnumConverter() },
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };
}

public static class Reports
{
    private static readonly char[] FormulaStarts = { '=', '+', '-', '@', '\t', '\r', '\n' };

    /// <summary>CSV hücresi: her zaman tırnaklanır; formül enjeksiyonuna karşı tehlikeli ilk karakterin önüne ' eklenir.</summary>
    public static string CsvCell(string? s)
    {
        s ??= "";
        if (s.Length > 0 && FormulaStarts.Contains(s[0])) s = "'" + s;
        return "\"" + s.Replace("\"", "\"\"") + "\"";
    }

    public static string ToCsv(ReportData d)
    {
        var sb = new StringBuilder();
        string[] header = { "Seviye", "Kategori", "Kural", "Başlık", "Hedef", "Hesap", "Kanıt", "İmza", "MITRE", "Gerekçe", "Düzeltme" };
        sb.AppendLine(string.Join(";", header.Select(CsvCell)));
        foreach (var f in d.Items)
            sb.AppendLine(string.Join(";", new[] { f.Severity.Tr(), f.Category, f.RuleId, f.Title, f.Target, f.Account, f.Evidence, f.Signature, f.Mitre, f.Rationale, f.Remediation }.Select(CsvCell)));
        return sb.ToString();
    }

    public static string ToJson(ReportData d) => JsonSerializer.Serialize(new
    {
        d.Scan.Machine, d.Scan.User, d.Scan.Elevated, d.Scan.TakenAt, d.Scan.ToolVersion, Baseline = d.BaselineName, d.Scan.Warnings, Findings = d.Items,
    }, Json.Options);

    private static string Summary(ReportData d) =>
        $"Toplam {d.Items.Count} bulgu — Yüksek: {d.Items.Count(i => i.Severity == Severity.High)}, Orta: {d.Items.Count(i => i.Severity == Severity.Medium)}, " +
        $"Düşük: {d.Items.Count(i => i.Severity == Severity.Low)}, Bilgi: {d.Items.Count(i => i.Severity == Severity.Info)}";

    private const string Disclaimer = "Bu rapor salt okunur bir yapılandırma denetimidir; hiçbir zafiyet sömürülmemiş, sistemde değişiklik yapılmamıştır. " +
                                      "Bulgular sezgiseldir ve doğrulanmalıdır; yönetici olmadan yapılan taramada bazı konumlar okunamaz.";

    private static string Coverage(ScanResult s) => s.Elevated ? "Evet (tam kapsam)" : "Hayır (kısıtlı kapsam)";

    public static string ToMarkdown(ReportData d)
    {
        static string M(string? s) => (s ?? "").Replace("|", "\\|").Replace("\r", " ").Replace("\n", " ");
        var sb = new StringBuilder();
        sb.AppendLine("# Crypton PrivEsc Check raporu").AppendLine();
        sb.AppendLine($"- Makine: **{M(d.Scan.Machine)}**, kullanıcı: {M(d.Scan.User)}, yönetici: {Coverage(d.Scan)}");
        sb.AppendLine($"- Tarama: {d.Scan.TakenAt:yyyy-MM-dd HH:mm}, sürüm {M(d.Scan.ToolVersion)}");
        if (d.BaselineName != null) sb.AppendLine($"- Referans: {M(d.BaselineName)} — yalnızca yeni bulgular");
        sb.AppendLine($"- {Summary(d)}").AppendLine().AppendLine($"> {Disclaimer}").AppendLine();
        sb.AppendLine("| Seviye | Kategori | Kural | Hedef | Hesap | Kanıt | Düzeltme |");
        sb.AppendLine("|---|---|---|---|---|---|---|");
        foreach (var f in d.Items)
            sb.AppendLine($"| {f.Severity.Tr()} | {M(f.Category)} | {M(f.RuleId)}{(f.Mitre != null ? " (" + M(f.Mitre) + ")" : "")} | `{M(f.Target)}` | {M(f.Account)} | {M(f.Evidence)} | {M(f.Remediation)} |");
        if (d.Scan.Warnings.Count > 0)
        {
            sb.AppendLine().AppendLine("## Uyarılar (kapsam sınırları)").AppendLine();
            foreach (var w in d.Scan.Warnings) sb.AppendLine("- " + M(w));
        }
        return sb.ToString();
    }

    public static string ToHtml(ReportData d)
    {
        static string H(string? s) => WebUtility.HtmlEncode(s ?? "");
        var sb = new StringBuilder();
        sb.AppendLine("<!DOCTYPE html><html lang=\"tr\"><head><meta charset=\"utf-8\"><title>Crypton PrivEsc Check raporu</title>");
        sb.AppendLine("<style>body{background:#121315;color:#E6E8EC;font-family:Segoe UI,sans-serif;margin:24px}h1{color:#A6FF00}table{border-collapse:collapse;width:100%;font-size:13px}" +
                      "th,td{border-bottom:1px solid #30333A;padding:6px 8px;text-align:left;vertical-align:top}th{background:#222428;color:#9CA1AA}code{color:#C8D0DA;word-break:break-all}" +
                      ".High{color:#FF6B5E;font-weight:600}.Medium{color:#FFC04D}.Low{color:#9CA1AA}.Info{color:#6C717A}.note{color:#9CA1AA}</style></head><body>");
        sb.AppendLine("<h1>Crypton PrivEsc Check raporu</h1><ul>");
        sb.AppendLine($"<li>Makine: <b>{H(d.Scan.Machine)}</b>, kullanıcı: {H(d.Scan.User)}, yönetici: {Coverage(d.Scan)}</li>");
        sb.AppendLine($"<li>Tarama: {d.Scan.TakenAt:yyyy-MM-dd HH:mm}, sürüm {H(d.Scan.ToolVersion)}</li>");
        if (d.BaselineName != null) sb.AppendLine($"<li>Referans: {H(d.BaselineName)} — yalnızca yeni bulgular</li>");
        sb.AppendLine($"<li>{H(Summary(d))}</li></ul><p class=\"note\">{H(Disclaimer)}</p>");
        sb.AppendLine("<table><tr><th>Seviye</th><th>Kategori</th><th>Kural</th><th>Hedef</th><th>Hesap</th><th>Kanıt</th><th>Gerekçe / Düzeltme</th></tr>");
        foreach (var f in d.Items)
            sb.AppendLine($"<tr><td class=\"{f.Severity}\">{H(f.Severity.Tr())}</td><td>{H(f.Category)}</td><td>{H(f.Title)}<br><span class=\"note\">{H(f.RuleId)} {H(f.Mitre)}</span></td>" +
                          $"<td><code>{H(f.Target)}</code></td><td>{H(f.Account)}</td><td>{H(f.Evidence)}{(f.Signature != null ? "<br><span class=\"note\">İmza: " + H(f.Signature) + "</span>" : "")}</td>" +
                          $"<td>{H(f.Rationale)}<br><b>Düzeltme:</b> {H(f.Remediation)}</td></tr>");
        sb.AppendLine("</table>");
        if (d.Scan.Warnings.Count > 0)
        {
            sb.AppendLine("<h2>Uyarılar (kapsam sınırları)</h2><ul>");
            foreach (var w in d.Scan.Warnings) sb.AppendLine($"<li>{H(w)}</li>");
            sb.AppendLine("</ul>");
        }
        sb.AppendLine("</body></html>");
        return sb.ToString();
    }

    public static void Write(ReportData d, string path)
    {
        var ext = Path.GetExtension(path).ToLowerInvariant();
        var text = ext switch
        {
            ".md" => ToMarkdown(d),
            ".html" or ".htm" => ToHtml(d),
            ".csv" => ToCsv(d),
            ".json" => ToJson(d),
            _ => throw new ArgumentException("Desteklenmeyen rapor biçimi (md, html, csv, json): " + ext),
        };
        var dir = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        File.WriteAllText(path, text, new UTF8Encoding(true));
    }
}
