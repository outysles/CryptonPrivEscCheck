namespace Crypton.PrivEscCheck.Core;

public sealed class CliOptions
{
    public bool Scan { get; set; }
    public bool Help { get; set; }
    public string? Baseline { get; set; }
    public string? SaveBaseline { get; set; }
    public string? Allowlist { get; set; }
    public bool NoAllowlist { get; set; }
    public List<string> Reports { get; } = new();
}

public static class Cli
{
    public const int ExitOk = 0, ExitError = 1, ExitHighFindings = 2;

    public const string Usage = """
        Crypton PrivEsc Check — komut satırı (salt okunur, yalnızca tespit)

          CryptonPrivEscCheck.exe --scan [seçenekler]

          --report <yol>           Rapor yaz (.md, .html, .csv, .json); birden çok kez verilebilir
          --baseline <dosya>       Referansla karşılaştır; yalnızca yeni bulgular raporlanır
          --save-baseline <dosya>  Bu taramayı referans JSON olarak kaydet
          --allowlist <dosya>      İzin listesi JSON (varsayılan: veri klasöründeki allowlist.json)
          --no-allowlist           İzin listesini uygulama
          --help                   Bu yardım

        Çıkış kodu: 0 = yüksek seviyeli bulgu yok, 2 = yüksek seviyeli bulgu var, 1 = hata.
        """;

    public static CliOptions? Parse(string[] args, out string? error)
    {
        error = null;
        var o = new CliOptions();
        for (var i = 0; i < args.Length; i++)
        {
            var a = args[i].ToLowerInvariant();
            string? Next()
            {
                if (i + 1 >= args.Length || args[i + 1].StartsWith("--")) return null;
                return args[++i];
            }
            switch (a)
            {
                case "--scan": o.Scan = true; break;
                case "--help" or "-h" or "/?": o.Help = true; break;
                case "--no-allowlist": o.NoAllowlist = true; break;
                case "--baseline": o.Baseline = Next() ?? Fail(ref error, "--baseline için dosya yolu gerekli."); break;
                case "--save-baseline": o.SaveBaseline = Next() ?? Fail(ref error, "--save-baseline için dosya yolu gerekli."); break;
                case "--allowlist": o.Allowlist = Next() ?? Fail(ref error, "--allowlist için dosya yolu gerekli."); break;
                case "--report":
                {
                    var p = Next();
                    if (p == null) { Fail(ref error, "--report için dosya yolu gerekli."); break; }
                    var ext = Path.GetExtension(p).ToLowerInvariant();
                    if (ext is not (".md" or ".html" or ".htm" or ".csv" or ".json")) { Fail(ref error, "Desteklenmeyen rapor uzantısı: " + ext); break; }
                    o.Reports.Add(p);
                    break;
                }
                default: Fail(ref error, "Bilinmeyen argüman: " + args[i]); break;
            }
            if (error != null) return null;
        }
        if (!o.Scan && !o.Help && (o.Baseline != null || o.SaveBaseline != null || o.Reports.Count > 0)) o.Scan = true;
        return o;
    }

    private static string? Fail(ref string? error, string msg)
    {
        error ??= msg;
        return null;
    }

    public static int Run(CliOptions o, TextWriter output, Func<ScanResult>? scanner = null)
    {
        if (o.Help || !o.Scan)
        {
            output.WriteLine(Usage);
            return ExitOk;
        }
        try
        {
            var baseline = o.Baseline != null ? Storage.LoadScan(o.Baseline) : null;
            output.WriteLine("Tarama başlıyor (salt okunur; hiçbir şey sömürülmez veya değiştirilmez)…");
            var scan = scanner != null ? scanner() : Scanner.Scan();
            output.WriteLine($"{scan.Findings.Count} bulgu. Yönetici: {(scan.Elevated ? "Evet (tam kapsam)" : "Hayır (kısıtlı kapsam)")}");
            foreach (var w in scan.Warnings) output.WriteLine("Uyarı: " + w);

            if (o.SaveBaseline != null)
            {
                Storage.SaveScan(scan, o.SaveBaseline);
                output.WriteLine("Referans kaydedildi: " + o.SaveBaseline);
            }

            var allow = o.NoAllowlist ? null : Storage.LoadAllowlist(o.Allowlist);
            var rows = Scanner.BuildRows(scan, baseline, true, allow);
            foreach (var f in rows.Where(f => f.Severity >= Severity.Medium))
                output.WriteLine($"[{f.Severity.Tr()}] {f.RuleId}: {f.Target}");
            var data = new ReportData { Scan = scan, BaselineName = o.Baseline != null ? Path.GetFileName(o.Baseline) : null, Items = rows };
            foreach (var r in o.Reports)
            {
                Reports.Write(data, r);
                output.WriteLine("Rapor yazıldı: " + r);
            }

            var high = rows.Count(r => r.Severity == Severity.High);
            output.WriteLine($"Raporlanan {rows.Count} bulgu — Yüksek {high}, Orta {rows.Count(r => r.Severity == Severity.Medium)}, " +
                             $"Düşük {rows.Count(r => r.Severity == Severity.Low)}, Bilgi {rows.Count(r => r.Severity == Severity.Info)}");
            return high > 0 ? ExitHighFindings : ExitOk;
        }
        catch (Exception ex)
        {
            output.WriteLine("Hata: " + ex.Message);
            return ExitError;
        }
    }
}
