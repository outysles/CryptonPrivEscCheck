using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

namespace Crypton.PrivEscCheck.Core;

/// <summary>Tek bir erişim denetim girdisi (ACE), SID biçiminde.</summary>
public sealed record Ace(string Sid, bool Allow, int Mask, bool InheritOnly = false);

public sealed record AclVerdict(bool Writable, string? Sid, int Rights);

/// <summary>Bir ACL'nin verilen SID kümesine (yönetici olmayan bağlam) yazma hakkı tanıyıp tanımadığını hesaplar.</summary>
public static class AclClassifier
{
    public const int WriteData = 0x2, AppendData = 0x4, Delete = 0x10000, WriteDac = 0x40000, WriteOwner = 0x80000;
    public const int GenericAll = 0x10000000, GenericWrite = 0x40000000;

    /// <summary>Dosya: içerik değiştirme veya izinleri/sahipliği değiştirme.</summary>
    public const int FileModify = WriteData | AppendData | WriteDac | WriteOwner | GenericAll | GenericWrite;
    /// <summary>Klasör: içine dosya oluşturma (FILE_ADD_FILE) veya izinleri değiştirme.</summary>
    public const int DirCreateFile = WriteData | WriteDac | WriteOwner | GenericAll | GenericWrite;
    /// <summary>Klasör: alt klasör oluşturma (FILE_ADD_SUBDIRECTORY).</summary>
    public const int DirCreateSubdir = AppendData | WriteDac | WriteOwner | GenericAll | GenericWrite;
    /// <summary>Kayıt defteri: KEY_SET_VALUE / KEY_CREATE_SUB_KEY / WRITE_DAC / WRITE_OWNER.</summary>
    public const int RegistryWrite = WriteData | AppendData | WriteDac | WriteOwner | GenericAll | GenericWrite;
    /// <summary>Hizmet: SERVICE_CHANGE_CONFIG / WRITE_DAC / WRITE_OWNER.</summary>
    public const int ServiceChange = WriteData | WriteDac | WriteOwner | GenericAll | GenericWrite;

    /// <summary>Yönetici eşdeğeri sayılan, raporlamada "düşük yetkili" kabul edilmeyen SID'ler.</summary>
    public static bool IsPrivilegedSid(string sid) =>
        sid is "S-1-5-18" or "S-1-5-19" or "S-1-5-20" or "S-1-5-32-544" or "S-1-5-32-548" or "S-1-5-32-549"
            or "S-1-5-32-550" or "S-1-5-32-551" or "S-1-3-0" or "S-1-3-1" or "S-1-5-9"
        || sid.StartsWith("S-1-5-80-", StringComparison.Ordinal)
        || sid.StartsWith("S-1-5-83-", StringComparison.Ordinal)
        || (sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) && (sid.EndsWith("-500") || sid.EndsWith("-512") || sid.EndsWith("-518") || sid.EndsWith("-519")));

    /// <summary>Her makinede yönetici olmayanları temsil eden iyi bilinen SID'ler.</summary>
    public static readonly string[] LowPrivWellKnown = { "S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-4" };

    /// <summary>Mevcut kullanıcı SID'leri + iyi bilinen düşük yetkili gruplar; yönetici eşdeğerleri çıkarılır.</summary>
    public static HashSet<string> LowPrivPrincipals(IEnumerable<string> tokenSids) =>
        tokenSids.Concat(LowPrivWellKnown).Where(s => !IsPrivilegedSid(s)).ToHashSet(StringComparer.OrdinalIgnoreCase);

    private static int MapGeneric(int mask, int wanted)
    {
        var m = mask;
        if ((mask & GenericAll) != 0) m |= wanted;
        if ((mask & GenericWrite) != 0) m |= WriteData | AppendData;
        return m;
    }

    public static AclVerdict Evaluate(IEnumerable<Ace> aces, ISet<string> principals, int wanted)
    {
        int denied = 0;
        var grants = new List<(string Sid, int Mask)>();
        foreach (var a in aces)
        {
            if (a.InheritOnly || !principals.Contains(a.Sid)) continue;
            var m = MapGeneric(a.Mask, wanted) & wanted;
            if (a.Allow) grants.Add((a.Sid, m)); else denied |= m;
        }
        foreach (var (sid, m) in grants)
        {
            var eff = m & ~denied & ~(GenericAll | GenericWrite);
            if (eff != 0) return new AclVerdict(true, sid, eff);
        }
        return new AclVerdict(false, null, 0);
    }

    public static string RightsText(int rights, bool service = false)
    {
        var parts = new List<string>();
        if ((rights & WriteData) != 0) parts.Add(service ? "SERVICE_CHANGE_CONFIG" : "Yazma/Dosya oluşturma");
        if (!service && (rights & AppendData) != 0) parts.Add("Ekleme/Alt klasör oluşturma");
        if ((rights & WriteDac) != 0) parts.Add("WRITE_DAC");
        if ((rights & WriteOwner) != 0) parts.Add("WRITE_OWNER");
        return string.Join(", ", parts);
    }
}

/// <summary>Tırnaksız hizmet yolu analizi.</summary>
public static class UnquotedPath
{
    /// <summary>
    /// Tırnaksız ve boşluk içeren bir yürütülebilir yol için Windows'un deneyeceği ara adayları döndürür:
    /// "C:\Program Files\My App\svc.exe -k" → (C:\, C:\Program.exe), (C:\Program Files\, C:\Program Files\My.exe).
    /// Tırnaklı, boşluksuz veya .exe içermeyen yollar için boş liste.
    /// </summary>
    public static List<(string Dir, string Candidate)> Candidates(string? imagePath)
    {
        var result = new List<(string, string)>();
        if (string.IsNullOrWhiteSpace(imagePath)) return result;
        var p = imagePath.Trim();
        if (p.StartsWith('"')) return result;
        var exeEnd = p.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (exeEnd < 0) return result;
        var exe = p[..(exeEnd + 4)];
        if (!exe.Contains(' ') || exe.Length < 3 || exe[1] != ':') return result;
        for (var i = 0; i < exe.Length; i++)
        {
            if (exe[i] != ' ') continue;
            var prefix = exe[..i];
            var slash = prefix.LastIndexOf('\\');
            if (slash < 0) continue;
            var dir = prefix[..(slash + 1)];
            result.Add((dir, prefix + ".exe"));
        }
        return result;
    }

    /// <summary>Adaylar içinde, verilen yoklayıcıya göre dosya oluşturulabilen ara klasörleri döndürür.</summary>
    public static List<string> WritableIntermediates(string? imagePath, Func<string, bool> canCreateFileIn) =>
        Candidates(imagePath).Select(c => c.Dir).Distinct(StringComparer.OrdinalIgnoreCase).Where(canCreateFileIn).ToList();
}

public static class AlwaysInstallElevated
{
    /// <summary>Sömürülebilirlik için HKLM VE HKCU değerlerinin ikisi de 1 olmalı.</summary>
    public static Severity? Evaluate(int? hklm, int? hkcu, out string ruleId)
    {
        ruleId = "REG-AIE";
        if (hklm == 1 && hkcu == 1) return Severity.High;
        if (hklm == 1 || hkcu == 1) { ruleId = "REG-AIE-PARTIAL"; return Severity.Low; }
        return null;
    }
}

public static class PrivilegeRisk
{
    private static readonly Dictionary<string, (Severity Sev, string Why)> Map = new(StringComparer.OrdinalIgnoreCase)
    {
        ["SeImpersonatePrivilege"] = (Severity.High, "Kimliğe bürünme: 'Potato' ailesi teknikleriyle SYSTEM belirteci elde edilebilir."),
        ["SeAssignPrimaryTokenPrivilege"] = (Severity.High, "Birincil belirteç atama: başka bir belirteçle süreç başlatılabilir."),
        ["SeBackupPrivilege"] = (Severity.High, "Yedekleme: ACL'leri atlayarak SAM/SYSTEM kovanları dahil her dosya okunabilir."),
        ["SeRestorePrivilege"] = (Severity.High, "Geri yükleme: ACL'leri atlayarak sistem dosyaları ve kayıt defteri yazılabilir."),
        ["SeTakeOwnershipPrivilege"] = (Severity.High, "Sahiplik alma: herhangi bir nesnenin sahipliği alınıp ACL'si değiştirilebilir."),
        ["SeDebugPrivilege"] = (Severity.High, "Hata ayıklama: SYSTEM süreçleri dahil her sürecin belleğine erişilebilir."),
        ["SeLoadDriverPrivilege"] = (Severity.High, "Sürücü yükleme: çekirdek kipinde kod çalıştırılabilir."),
        ["SeTcbPrivilege"] = (Severity.High, "İşletim sisteminin parçası gibi davranma: rastgele belirteç oluşturulabilir."),
        ["SeCreateTokenPrivilege"] = (Severity.High, "Belirteç oluşturma: istenen grupları içeren belirteç üretilebilir."),
        ["SeManageVolumePrivilege"] = (Severity.Medium, "Birim yönetimi: birim üzerinde düşük düzey yazma ile sistem dosyaları değiştirilebilir."),
    };

    /// <summary>
    /// Ayrıcalığın risk seviyesini döndürür; listede yoksa null. Yönetici (yükseltilmiş) bağlamda bu ayrıcalıklar beklenir,
    /// bu yüzden seviye Bilgi'ye düşürülür.
    /// </summary>
    public static (Severity Severity, string Why)? Assess(string privilege, bool elevated)
    {
        if (!Map.TryGetValue(privilege, out var r)) return null;
        return (elevated ? Severity.Info : r.Sev, r.Why);
    }

    public static IEnumerable<string> Known => Map.Keys;
}

public sealed record GppHit(string Element, string? UserName, string? Changed);

/// <summary>Grup İlkesi tercih XML'lerinde (Groups.xml, Services.xml, ...) boş olmayan cpassword özniteliği arar. Değer çözülmez.</summary>
public static class GppDetector
{
    public static readonly string[] FileNames = { "Groups.xml", "Services.xml", "ScheduledTasks.xml", "DataSources.xml", "Drives.xml", "Printers.xml" };

    public static List<GppHit> Find(string xml)
    {
        var hits = new List<GppHit>();
        XDocument doc;
        try { doc = XDocument.Parse(xml, LoadOptions.None); }
        catch (XmlException) { return hits; }
        foreach (var el in doc.Descendants())
        {
            var cp = el.Attribute("cpassword")?.Value;
            if (string.IsNullOrEmpty(cp)) continue;
            var owner = el.Parent ?? el;
            var user = el.Attribute("userName")?.Value ?? el.Attribute("accountName")?.Value ?? el.Attribute("runAs")?.Value ?? el.Attribute("username")?.Value;
            hits.Add(new GppHit(owner.Name.LocalName, user, owner.Attribute("changed")?.Value));
        }
        return hits;
    }
}

/// <summary>unattend.xml/sysprep içinde gerçek (silinmemiş) parola değeri olup olmadığını denetler. Değer döndürülmez.</summary>
public static class UnattendDetector
{
    private static readonly Regex PasswordBlock = new(@"<(?:\w+:)?(Password|AdministratorPassword|AutoLogon)\b[^>]*>(.*?)</(?:\w+:)?\1>", RegexOptions.Singleline | RegexOptions.IgnoreCase);
    private static readonly Regex ValueEl = new(@"<(?:\w+:)?Value>\s*([^<]*?)\s*</(?:\w+:)?Value>", RegexOptions.IgnoreCase);
    private static readonly Regex IniPassword = new(@"^\s*(AdminPassword|Password)\s*=\s*""?([^""\r\n]*)", RegexOptions.Multiline | RegexOptions.IgnoreCase);

    public static bool HasCredential(string text)
    {
        foreach (Match m in PasswordBlock.Matches(text))
            foreach (Match v in ValueEl.Matches(m.Groups[2].Value))
                if (IsReal(v.Groups[1].Value)) return true;
        foreach (Match m in IniPassword.Matches(text))
            if (IsReal(m.Groups[2].Value)) return true;
        return false;
    }

    private static bool IsReal(string v) =>
        v.Length > 0 && !v.Contains("*SENSITIVE*DATA*DELETED*", StringComparison.OrdinalIgnoreCase) && v != "*";
}

/// <summary>Komut satırı argümanlarında geçen betik dosyalarını bulur.</summary>
public static class ScriptRefs
{
    private static readonly Regex Script = new(@"(?:""([^""]+\.(?:bat|cmd|ps1|vbs|vbe|js|jse|wsf|py))""|([A-Za-z]:\\[^\s""]+\.(?:bat|cmd|ps1|vbs|vbe|js|jse|wsf|py))\b)", RegexOptions.IgnoreCase);

    public static List<string> Find(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine)) return new();
        return Script.Matches(commandLine).Select(m => m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value)
            .Where(p => p.Length > 3 && p[1] == ':').Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }
}

public static class Scoring
{
    /// <summary>Hesap adı SYSTEM / yönetici eşdeğeri mi?</summary>
    public static bool IsPrivilegedAccount(string? account)
    {
        if (string.IsNullOrWhiteSpace(account)) return true; // hizmetlerde boş ObjectName = LocalSystem
        var a = account.Trim();
        return a.Equals("LocalSystem", StringComparison.OrdinalIgnoreCase)
            || a.Equals("SYSTEM", StringComparison.OrdinalIgnoreCase)
            || a.EndsWith("\\SYSTEM", StringComparison.OrdinalIgnoreCase)
            || a == "S-1-5-18"
            || a.Equals("Administrators", StringComparison.OrdinalIgnoreCase)
            || a.EndsWith("\\Administrators", StringComparison.OrdinalIgnoreCase)
            || a == "S-1-5-32-544";
    }

    /// <summary>LocalService / NetworkService: ayrıcalıkları (SeImpersonate) nedeniyle SYSTEM'e yükseltilebilir hesaplar.</summary>
    public static bool IsServiceAccount(string? account)
    {
        if (string.IsNullOrWhiteSpace(account)) return false;
        var a = account.Trim();
        return a.Contains("LocalService", StringComparison.OrdinalIgnoreCase) || a.Contains("NetworkService", StringComparison.OrdinalIgnoreCase)
            || a.Contains("LOCAL SERVICE", StringComparison.OrdinalIgnoreCase) || a.Contains("NETWORK SERVICE", StringComparison.OrdinalIgnoreCase)
            || a is "S-1-5-19" or "S-1-5-20";
    }

    /// <summary>
    /// Yazılabilir hedefin seviyesi: SYSTEM/yönetici bağlamında çalışan → Yüksek; LocalService/NetworkService → Orta;
    /// diğer hesaplar → Düşük. Doğrudan değiştirme yerine klasör/DLL gibi dolaylı yollar bir kademe düşürülür.
    /// </summary>
    public static Severity ForWritable(string? account, bool indirect)
    {
        var s = IsPrivilegedAccount(account) ? Severity.High : IsServiceAccount(account) ? Severity.Medium : Severity.Low;
        if (indirect && s > Severity.Low) s--;
        return s;
    }
}
