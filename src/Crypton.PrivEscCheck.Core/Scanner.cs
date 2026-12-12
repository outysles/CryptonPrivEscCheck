using System.Collections.Concurrent;
using System.Reflection;
using System.Security.Principal;

namespace Crypton.PrivEscCheck.Core;

public static class Scanner
{
    public static bool IsElevated()
    {
        try
        {
            using var id = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch { return false; }
    }

    public static string ToolVersion =>
        Assembly.GetEntryAssembly()?.GetName().Version?.ToString(3) ?? typeof(Scanner).Assembly.GetName().Version?.ToString(3) ?? "1.0.0";

    /// <summary>Tüm denetimleri salt okunur olarak çalıştırır. Sistemde hiçbir şey değiştirilmez.</summary>
    public static ScanResult Scan(IProgress<string>? progress = null)
    {
        var ctx = CheckContext.ForCurrentUser(IsElevated());
        if (!ctx.Elevated)
            ctx.Warn("Yönetici yetkisi olmadan çalışıyor: bazı hizmet/görev tanımları, korumalı dosyaların ACL'leri ve SYSTEM görevleri okunamayabilir (kısıtlı kapsam).");

        var steps = new (string Label, Action<CheckContext> Run)[]
        {
            ("Hizmetler", ServiceChecks.Run),
            ("Kayıt defteri", RegistryChecks.Run),
            ("Sistem PATH'i", PathChecks.Run),
            ("Zamanlanmış görevler", TaskChecks.Run),
            ("Belirteç ayrıcalıkları", TokenChecks.Run),
            ("Kimlik bilgisi kalıntıları", CredentialChecks.Run),
            ("Sıkılaştırma ayarları", HardeningChecks.Run),
            ("Başlangıç klasörü", StartupChecks.Run),
        };
        foreach (var (label, run) in steps)
        {
            progress?.Report(label + " denetleniyor…");
            try { run(ctx); }
            catch (Exception ex) { ctx.Warn($"{label} denetlenemedi: {ex.Message}"); }
        }

        var findings = ctx.Findings.GroupBy(f => f.Key).Select(g => g.OrderByDescending(f => f.Severity).First()).ToList();
        progress?.Report("İkili dosyaların Authenticode imzaları denetleniyor…");
        var sigCache = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var withBinary = findings.Where(f => f.BinaryPath != null).ToList();
        Parallel.ForEach(withBinary.Take(400), new ParallelOptions { MaxDegreeOfParallelism = 4 }, f =>
        {
            f.Signature = sigCache.GetOrAdd(f.BinaryPath!, p =>
            {
                try
                {
                    if (!File.Exists(p)) return "Dosya yok";
                    var (st, signer) = WinTrust.Verify(p);
                    var text = st switch
                    {
                        SignatureStatus.Valid => "İmzalı",
                        SignatureStatus.ValidCatalog => "İmzalı (katalog)",
                        SignatureStatus.Unsigned => "İmzasız",
                        SignatureStatus.Invalid => "Geçersiz imza",
                        _ => "Denetlenmedi",
                    };
                    return signer != null ? text + " — " + signer : text;
                }
                catch { return "Denetlenemedi"; }
            });
        });

        if (ctx.Probe.AccessDenied > 0)
            ctx.Warn($"{ctx.Probe.AccessDenied} nesnenin izinleri okunamadı (erişim reddedildi).");

        return new ScanResult
        {
            Machine = Environment.MachineName,
            User = Environment.UserDomainName + "\\" + Environment.UserName,
            Elevated = ctx.Elevated,
            TakenAt = DateTime.Now,
            ToolVersion = ToolVersion,
            Findings = Sort(findings),
            Warnings = ctx.Warnings.ToList(),
        };
    }

    public static List<Finding> Sort(IEnumerable<Finding> f) =>
        f.OrderByDescending(x => x.Severity).ThenBy(x => x.Category).ThenBy(x => x.RuleId).ThenBy(x => x.Target).ToList();

    /// <summary>Görünüm/rapor satırları: izin listesi uygulanır; referans verilip <paramref name="onlyNew"/> ise yalnızca referansta olmayan bulgular.</summary>
    public static List<Finding> BuildRows(ScanResult scan, ScanResult? baseline, bool onlyNew, Allowlist? allow)
    {
        IEnumerable<Finding> rows = scan.Findings;
        if (baseline != null && onlyNew)
        {
            var known = baseline.Findings.Select(f => f.Key).ToHashSet();
            rows = rows.Where(f => !known.Contains(f.Key));
        }
        if (allow != null) rows = rows.Where(f => !allow.Hides(f));
        return Sort(rows);
    }
}
