using System.Collections.Concurrent;
using System.Management;
using Microsoft.Win32;

namespace Crypton.PrivEscCheck.Core;

public sealed class CheckContext
{
    public required Probe Probe { get; init; }
    public bool Elevated { get; init; }
    public CommandLineResolver Resolver { get; } = CommandLineResolver.CreateDefault();
    public string WinDir { get; } = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
    public ConcurrentBag<Finding> Findings { get; } = new();
    public ConcurrentQueue<string> Warnings { get; } = new();

    public string? CurrentUserSid { get; init; }
    public string CurrentUserName { get; init; } = Environment.UserDomainName + "\\" + Environment.UserName;
    /// <summary>Kullanıcı Administrators grubunun üyesi mi (UAC ile filtrelenmiş "yalnızca reddet" grubu dahil)?</summary>
    public bool CurrentUserIsAdminMember { get; init; }

    public bool IsCurrentUser(string account) =>
        account.Equals(CurrentUserSid, StringComparison.OrdinalIgnoreCase)
        || account.Equals(CurrentUserName, StringComparison.OrdinalIgnoreCase)
        || account.Equals(Environment.UserName, StringComparison.OrdinalIgnoreCase);

    public static CheckContext ForCurrentUser(bool elevated)
    {
        string? sid = null;
        var admin = elevated;
        try
        {
            using var id = System.Security.Principal.WindowsIdentity.GetCurrent();
            sid = id.User?.Value;
            admin |= id.Claims.Any(c => c.Value == "S-1-5-32-544");
        }
        catch { }
        return new CheckContext { Probe = Probe.ForCurrentUser(), Elevated = elevated, CurrentUserSid = sid, CurrentUserIsAdminMember = admin };
    }

    public void Add(Finding f) => Findings.Add(f);
    public void Warn(string s) { if (Warnings.Count < 200) Warnings.Enqueue(s); }
}

internal static class RegRead
{
    public static object? Value(RegistryKey root, string sub, string name)
    {
        try
        {
            using var k = root.OpenSubKey(sub);
            return k?.GetValue(name, null, RegistryValueOptions.None);
        }
        catch { return null; }
    }

    public static int? Int(RegistryKey root, string sub, string name) => Value(root, sub, name) switch
    {
        int i => i,
        string s when int.TryParse(s, out var n) => n,
        _ => null,
    };
}

/// <summary>Hizmet yapılandırma hataları: yazılabilir ikili/klasör/DLL/betik, tırnaksız yol, zayıf hizmet DACL'i, yazılabilir kayıt anahtarı.</summary>
public static class ServiceChecks
{
    private const string Root = @"SYSTEM\CurrentControlSet\Services";

    public static void Run(CheckContext ctx)
    {
        using var root = Registry.LocalMachine.OpenSubKey(Root);
        if (root == null) { ctx.Warn("Hizmet listesi okunamadı."); return; }
        var names = root.GetSubKeyNames();
        Parallel.ForEach(names, new ParallelOptions { MaxDegreeOfParallelism = Math.Max(2, Environment.ProcessorCount) }, name =>
        {
            try { CheckOne(ctx, root, name); }
            catch (Exception ex) { ctx.Warn($"Hizmet {name} denetlenemedi: {ex.Message}"); }
        });
    }

    private static void CheckOne(CheckContext ctx, RegistryKey root, string name)
    {
        using var k = root.OpenSubKey(name);
        if (k == null) return;
        if (k.GetValue("Type") is not int type || (type & 0x30) == 0) return;
        var image = k.GetValue("ImagePath") as string;
        if (string.IsNullOrWhiteSpace(image)) return;
        var account = k.GetValue("ObjectName") as string ?? "LocalSystem";
        var start = k.GetValue("Start") is int s ? s : -1;
        var startText = start switch { 2 => "Otomatik", 3 => "İsteğe bağlı", 4 => "Devre dışı", _ => start.ToString() };
        var target = $"{name} ({startText})";
        var keyPath = @"HKLM\" + Root + "\\" + name;
        var exe = ctx.Resolver.Resolve(image).Path;
        var p = ctx.Probe;

        if (exe != null)
        {
            if (p.File(exe) is { Writable: true } fv)
                ctx.Add(Rules.Make("SVC-BIN-WRITABLE", Scoring.ForWritable(account, false), exe, $"Hizmet: {target}; {p.Describe(fv)}", account, exe));
            var dir = Path.GetDirectoryName(exe);
            if (dir != null && p.Dir(dir) is { Writable: true } dv)
                ctx.Add(Rules.Make("SVC-DIR-WRITABLE", Scoring.ForWritable(account, true), dir, $"Hizmet: {target}; ikili: {exe}; {p.Describe(dv)}", account, exe));
        }

        var cands = UnquotedPath.Candidates(image);
        if (cands.Count > 0)
        {
            var writable = UnquotedPath.WritableIntermediates(image, p.CanCreateFileIn);
            if (writable.Count > 0)
                ctx.Add(Rules.Make("SVC-UNQUOTED", Scoring.ForWritable(account, false), image,
                    $"Hizmet: {target}; yazılabilir ara klasör(ler): {string.Join(", ", writable.Select(d => d + " [" + p.Describe(p.Dir(d)!) + "]"))}", account, exe));
            else
                ctx.Add(Rules.Make("SVC-UNQUOTED-INFO", Scoring.IsPrivilegedAccount(account) ? Severity.Low : Severity.Info, image,
                    $"Hizmet: {target}; denenecek adaylar: {string.Join(", ", cands.Select(c => c.Candidate))}", account, exe));
        }

        var dacl = Native.ServiceDacl(name);
        if (dacl != null)
        {
            var v = AclClassifier.Evaluate(dacl, p.Principals, AclClassifier.ServiceChange);
            if (v.Writable)
                ctx.Add(Rules.Make("SVC-ACL-WEAK", Severity.High, name, $"Hizmet: {target}; {p.Describe(v, service: true)}; hesap: {account}", account, exe));
        }

        if (p.Key(Registry.LocalMachine, Root + "\\" + name) is { Writable: true } kv)
            ctx.Add(Rules.Make("SVC-REG-WRITABLE", Severity.High, keyPath, $"Hizmet: {target}; {p.Describe(kv)}", account, exe));

        string? dll = null;
        try
        {
            using var par = k.OpenSubKey("Parameters");
            dll = par?.GetValue("ServiceDll") as string;
        }
        catch { }
        if (!string.IsNullOrWhiteSpace(dll))
        {
            var dllPath = ctx.Resolver.Locate(dll, ".dll");
            if (dllPath != null && p.File(dllPath) is { Writable: true } lv)
                ctx.Add(Rules.Make("SVC-DLL-WRITABLE", Scoring.ForWritable(account, false), dllPath, $"Hizmet: {target}; {p.Describe(lv)}", account, dllPath));
        }

        foreach (var script in ScriptRefs.Find(image))
            if (p.File(script) is { Writable: true } sv)
                ctx.Add(Rules.Make("SVC-SCRIPT-WRITABLE", Scoring.ForWritable(account, false), script, $"Hizmet: {target}; {p.Describe(sv)}", account));
    }
}

public static class RegistryChecks
{
    private static readonly string[] AutorunKeys =
    {
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    };

    private static readonly string[] SensitiveKeys =
    {
        @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        @"SYSTEM\CurrentControlSet\Control\Lsa",
        @"SYSTEM\CurrentControlSet\Control\Session Manager",
        @"SYSTEM\CurrentControlSet\Services",
    };

    public static void Run(CheckContext ctx)
    {
        const string installer = @"SOFTWARE\Policies\Microsoft\Windows\Installer";
        var lm = RegRead.Int(Registry.LocalMachine, installer, "AlwaysInstallElevated");
        var cu = RegRead.Int(Registry.CurrentUser, installer, "AlwaysInstallElevated");
        if (AlwaysInstallElevated.Evaluate(lm, cu, out var rule) is { } sev)
            ctx.Add(Rules.Make(rule, sev, @"HKLM+HKCU\" + installer, $"HKLM={lm?.ToString() ?? "yok"}, HKCU={cu?.ToString() ?? "yok"}"));

        var p = ctx.Probe;
        foreach (var key in AutorunKeys)
        {
            if (p.Key(Registry.LocalMachine, key) is { Writable: true } kv)
                ctx.Add(Rules.Make("REG-AUTORUN-WRITABLE", Severity.High, @"HKLM\" + key, p.Describe(kv)));
            try
            {
                using var k = Registry.LocalMachine.OpenSubKey(key);
                if (k == null) continue;
                foreach (var v in k.GetValueNames())
                {
                    if (k.GetValue(v) is not string cmd) continue;
                    var exe = ctx.Resolver.Resolve(cmd).Path;
                    if (exe != null && p.File(exe) is { Writable: true } fv)
                        ctx.Add(Rules.Make("REG-AUTORUN-BIN-WRITABLE", Severity.High, exe, $@"HKLM\{key}\{v}; {p.Describe(fv)}", "Oturum açan her kullanıcı", exe));
                }
            }
            catch { }
        }

        foreach (var key in SensitiveKeys)
            if (p.Key(Registry.LocalMachine, key) is { Writable: true } sv)
                ctx.Add(Rules.Make("REG-SENSITIVE-WRITABLE", Severity.High, @"HKLM\" + key, p.Describe(sv)));

        const string winlogon = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
        if (RegRead.Value(Registry.LocalMachine, winlogon, "DefaultPassword") is string pw && pw.Length > 0)
        {
            var user = RegRead.Value(Registry.LocalMachine, winlogon, "DefaultUserName") as string;
            var auto = RegRead.Value(Registry.LocalMachine, winlogon, "AutoAdminLogon") as string;
            ctx.Add(Rules.Make("CRED-AUTOLOGON", Severity.High, @"HKLM\" + winlogon + @"\DefaultPassword",
                $"DefaultUserName={user ?? "-"}, AutoAdminLogon={auto ?? "-"}, DefaultPassword mevcut (değer gösterilmez)"));
        }
    }
}

public static class PathChecks
{
    public static void Run(CheckContext ctx)
    {
        var raw = RegRead.Value(Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", "Path") as string
                  ?? Environment.GetEnvironmentVariable("PATH", EnvironmentVariableTarget.Machine) ?? "";
        var p = ctx.Probe;
        foreach (var entry in raw.Split(';').Select(s => Environment.ExpandEnvironmentVariables(s.Trim().Trim('"'))).Where(s => s.Length > 2).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (!Path.IsPathFullyQualified(entry)) continue;
            if (Directory.Exists(entry))
            {
                if (p.Dir(entry) is { Writable: true } v)
                    ctx.Add(Rules.Make("PATH-WRITABLE", Severity.High, entry, p.Describe(v), "SYSTEM süreçleri (DLL arama sırası)"));
            }
            else
            {
                var (creatable, ancestor, verdict) = p.MissingDirCreatable(entry);
                if (creatable && verdict != null)
                    ctx.Add(Rules.Make("PATH-MISSING-CREATABLE", Severity.Medium, entry, $"Klasör yok; üst klasör {ancestor} içinde oluşturulabilir — {p.Describe(verdict)}"));
            }
        }
    }
}

public static class TaskChecks
{
    public static void Run(CheckContext ctx)
    {
        var tasks = new List<TaskInfo>();
        try
        {
            var t = Type.GetTypeFromProgID("Schedule.Service");
            if (t != null)
            {
                dynamic svc = Activator.CreateInstance(t)!;
                svc.Connect();
                Walk(ctx, svc.GetFolder("\\"), tasks, 0);
            }
        }
        catch (Exception ex) { ctx.Warn("Görev Zamanlayıcı okunamadı: " + ex.Message); }

        var p = ctx.Probe;
        foreach (var ti in tasks)
        {
            if (ti.RunAs == null || IsBuiltinUsers(ti.RunAs)) continue;
            var highest = ti.RunLevel == "HighestAvailable";
            var shown = ti.RunAs.StartsWith("S-1-") ? p.NameOf(ti.RunAs) : ti.RunAs;
            Severity sevDirect;
            if (Scoring.IsPrivilegedAccount(ti.RunAs) || Scoring.IsServiceAccount(ti.RunAs)) sevDirect = Scoring.ForWritable(ti.RunAs, false);
            else if (ctx.IsCurrentUser(ti.RunAs) || ctx.IsCurrentUser(shown))
            {
                // Kendi hesabıyla çalışan görev yetki sınırı aşmaz; yalnızca yönetici grubu üyesi + en yüksek yetki ise UAC atlatma düzeyinde risktir.
                if (!(highest && ctx.CurrentUserIsAdminMember)) continue;
                sevDirect = Severity.Medium;
                shown += " (geçerli kullanıcı, en yüksek yetki)";
            }
            else if (highest) { sevDirect = Severity.Medium; shown += " (en yüksek yetki)"; }
            else continue;
            if (sevDirect == Severity.Low) continue;
            foreach (var a in ti.Actions.Where(a => a.Kind == "Exec"))
            {
                var exe = ctx.Resolver.Resolve(StartupQuote(a.Command) + " " + a.Arguments).Path;
                var ctxText = $"Görev: {ti.Path}; etkin: {(ti.Enabled ? "Evet" : "Hayır")}";
                if (exe != null)
                {
                    if (p.File(exe) is { Writable: true } fv)
                        ctx.Add(Rules.Make("TASK-BIN-WRITABLE", sevDirect, exe, $"{ctxText}; {p.Describe(fv)}", shown, exe));
                    var dir = Path.GetDirectoryName(exe);
                    if (dir != null && p.Dir(dir) is { Writable: true } dv)
                        ctx.Add(Rules.Make("TASK-DIR-WRITABLE", sevDirect > Severity.Low ? sevDirect - 1 : sevDirect, dir, $"{ctxText}; ikili: {exe}; {p.Describe(dv)}", shown, exe));
                }
                foreach (var script in ScriptRefs.Find(Environment.ExpandEnvironmentVariables(a.Arguments + " " + a.Command)))
                    if (p.File(script) is { Writable: true } sv)
                        ctx.Add(Rules.Make("TASK-SCRIPT-WRITABLE", sevDirect, script, $"{ctxText}; {p.Describe(sv)}", shown));
            }
        }
    }

    private static bool IsBuiltinUsers(string a) => a is "S-1-5-32-545" || a.EndsWith("\\Users", StringComparison.OrdinalIgnoreCase) || a.Equals("Users", StringComparison.OrdinalIgnoreCase);

    private static string StartupQuote(string s) => s.Contains(' ') && !s.StartsWith('"') ? "\"" + s + "\"" : s;

    private static void Walk(CheckContext ctx, dynamic folder, List<TaskInfo> into, int depth)
    {
        if (depth > 16 || into.Count > 5000) return;
        try
        {
            foreach (dynamic t in folder.GetTasks(1))
            {
                try { into.Add(TaskXmlParser.Parse((string)t.Xml, (string)t.Path)); }
                catch { }
            }
        }
        catch { ctx.Warn("Görev klasörü okunamadı: " + (string)folder.Path); }
        try
        {
            foreach (dynamic f in folder.GetFolders(0)) Walk(ctx, f, into, depth + 1);
        }
        catch { }
    }
}

public static class TokenChecks
{
    public static void Run(CheckContext ctx)
    {
        foreach (var (name, enabled) in Native.TokenPrivileges())
        {
            if (PrivilegeRisk.Assess(name, ctx.Elevated) is not { } r) continue;
            var ev = (enabled ? "Etkin" : "Mevcut, devre dışı (süreç tarafından etkinleştirilebilir)") + ". " + r.Why +
                     (ctx.Elevated ? " Yükseltilmiş yönetici belirtecinde beklenen bir durumdur." : "");
            ctx.Add(Rules.Make("TOKEN-PRIV", r.Severity, name, ev, Environment.UserDomainName + "\\" + Environment.UserName));
        }
    }
}

public static class CredentialChecks
{
    public static void Run(CheckContext ctx)
    {
        var w = ctx.WinDir;
        var sysDrive = Path.GetPathRoot(w) ?? @"C:\";
        var unattend = new[]
        {
            Path.Combine(w, @"Panther\Unattend.xml"), Path.Combine(w, @"Panther\Unattend\Unattend.xml"), Path.Combine(w, @"Panther\autounattend.xml"),
            Path.Combine(w, @"System32\Sysprep\unattend.xml"), Path.Combine(w, @"System32\Sysprep\sysprep.xml"), Path.Combine(w, @"System32\Sysprep\Panther\unattend.xml"),
            Path.Combine(w, @"System32\sysprep.inf"), Path.Combine(sysDrive, "unattend.xml"), Path.Combine(sysDrive, "autounattend.xml"), Path.Combine(sysDrive, "sysprep.inf"),
        };
        foreach (var f in unattend.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                if (!File.Exists(f)) continue;
                var len = new FileInfo(f).Length;
                if (len > 4_000_000) continue;
                var text = File.ReadAllText(f);
                if (UnattendDetector.HasCredential(text))
                    ctx.Add(Rules.Make("CRED-UNATTEND", Severity.High, f, "Dosyada silinmemiş parola alanı var (değer gösterilmez); dosya geçerli kullanıcı tarafından okunabiliyor."));
                else
                    ctx.Add(Rules.Make("CRED-UNATTEND-FILE", Severity.Low, f, "Parola alanı bulunmadı veya *SENSITIVE*DATA*DELETED* ile temizlenmiş."));
            }
            catch (UnauthorizedAccessException) { ctx.Warn("Okunamadı (yetki): " + f); }
            catch { }
        }

        var gppRoots = new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Microsoft\Group Policy\History"),
            Path.Combine(w, @"SYSVOL\sysvol"),
        };
        var scanned = 0;
        foreach (var root in gppRoots.Where(Directory.Exists))
        {
            foreach (var f in BoundedFiles(root, 10, 5000))
            {
                if (!GppDetector.FileNames.Contains(Path.GetFileName(f), StringComparer.OrdinalIgnoreCase)) continue;
                if (++scanned > 1000) break;
                try
                {
                    if (new FileInfo(f).Length > 2_000_000) continue;
                    var hits = GppDetector.Find(File.ReadAllText(f));
                    if (hits.Count > 0)
                        ctx.Add(Rules.Make("CRED-GPP", Severity.High, f,
                            $"{hits.Count} öğede boş olmayan cpassword var (değer gösterilmez): " + string.Join(", ", hits.Take(5).Select(h => $"{h.Element}{(h.UserName != null ? " / " + h.UserName : "")}")) +
                            ". Değer herkesçe bilinen sabit anahtarla çözülebilir; öğeyi kaldırın."));
                }
                catch (UnauthorizedAccessException) { ctx.Warn("Okunamadı (yetki): " + f); }
                catch { }
            }
        }

        try
        {
            var creds = Native.CredentialTargets();
            if (creds.Count > 0)
            {
                var domain = creds.Count(c => c.Type == 2);
                ctx.Add(Rules.Make("CRED-SAVED", domain > 0 ? Severity.Medium : Severity.Low, "Credential Manager",
                    $"{creds.Count} kayıtlı kimlik bilgisi ({domain} etki alanı parolası). Hedefler: " + string.Join(", ", creds.Take(10).Select(c => c.Target)) +
                    (creds.Count > 10 ? " …" : "") + ". İçerik okunmadı.", Environment.UserName));
            }
        }
        catch { }

        try
        {
            using var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Terminal Server Client\Servers");
            var servers = k?.GetSubKeyNames() ?? Array.Empty<string>();
            if (servers.Length > 0)
                ctx.Add(Rules.Make("CRED-RDP", Severity.Info, @"HKCU\Software\Microsoft\Terminal Server Client\Servers",
                    $"{servers.Length} kayıtlı RDP sunucusu: " + string.Join(", ", servers.Take(10)), Environment.UserName));
        }
        catch { }
    }

    internal static IEnumerable<string> BoundedFiles(string root, int maxDepth, int maxFiles)
    {
        var stack = new Stack<(string, int)>();
        stack.Push((root, 0));
        var n = 0;
        while (stack.Count > 0)
        {
            var (d, depth) = stack.Pop();
            string[] files = Array.Empty<string>(), dirs = Array.Empty<string>();
            try { files = Directory.GetFiles(d); if (depth < maxDepth) dirs = Directory.GetDirectories(d); } catch { }
            foreach (var f in files)
            {
                if (++n > maxFiles) yield break;
                yield return f;
            }
            foreach (var s in dirs) stack.Push((s, depth + 1));
        }
    }
}

public static class HardeningChecks
{
    public static void Run(CheckContext ctx)
    {
        const string sys = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
        var lua = RegRead.Int(Registry.LocalMachine, sys, "EnableLUA");
        if (lua == 0) ctx.Add(Rules.Make("HARD-UAC-OFF", Severity.High, @"HKLM\" + sys + @"\EnableLUA", "EnableLUA=0"));
        var cpa = RegRead.Int(Registry.LocalMachine, sys, "ConsentPromptBehaviorAdmin");
        if (cpa == 0) ctx.Add(Rules.Make("HARD-UAC-NOPROMPT", Severity.Medium, @"HKLM\" + sys + @"\ConsentPromptBehaviorAdmin", "ConsentPromptBehaviorAdmin=0 (sormadan yükselt)"));
        if (RegRead.Int(Registry.LocalMachine, sys, "LocalAccountTokenFilterPolicy") == 1)
            ctx.Add(Rules.Make("HARD-UAC-REMOTE", Severity.Medium, @"HKLM\" + sys + @"\LocalAccountTokenFilterPolicy", "LocalAccountTokenFilterPolicy=1"));

        const string lsa = @"SYSTEM\CurrentControlSet\Control\Lsa";
        var ppl = RegRead.Int(Registry.LocalMachine, lsa, "RunAsPPL");
        if (ppl is not (1 or 2))
            ctx.Add(Rules.Make("HARD-LSA-PPL", Severity.Medium, @"HKLM\" + lsa + @"\RunAsPPL", $"RunAsPPL={ppl?.ToString() ?? "tanımsız"}"));

        const string wd = @"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest";
        if (RegRead.Int(Registry.LocalMachine, wd, "UseLogonCredential") == 1)
            ctx.Add(Rules.Make("HARD-WDIGEST", Severity.High, @"HKLM\" + wd + @"\UseLogonCredential", "UseLogonCredential=1"));

        try
        {
            var scope = new ManagementScope(@"\\.\root\Microsoft\Windows\DeviceGuard");
            scope.Connect();
            using var s = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT SecurityServicesRunning FROM Win32_DeviceGuard"));
            var running = false;
            foreach (ManagementObject o in s.Get())
                if (o["SecurityServicesRunning"] is uint[] arr && arr.Contains(1u)) running = true;
            if (!running)
                ctx.Add(Rules.Make("HARD-CREDGUARD", Severity.Low, "Credential Guard", "Win32_DeviceGuard.SecurityServicesRunning içinde Credential Guard (1) yok."));
        }
        catch (Exception ex) { ctx.Warn("Credential Guard durumu okunamadı: " + ex.Message); }

        var laps = RegRead.Value(Registry.LocalMachine, @"SOFTWARE\Policies\Microsoft Services\AdmPwd", "AdmPwdEnabled") is int le && le == 1
                   || RegRead.Value(Registry.LocalMachine, @"SOFTWARE\Microsoft\Policies\LAPS", "BackupDirectory") is int b1 && b1 != 0
                   || RegRead.Value(Registry.LocalMachine, @"SOFTWARE\Policies\Microsoft\LAPS", "BackupDirectory") is int b2 && b2 != 0
                   || RegRead.Value(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS", "BackupDirectory") is int b3 && b3 != 0;
        if (!laps)
        {
            var joined = Native.IsDomainJoined();
            ctx.Add(Rules.Make("HARD-LAPS", joined ? Severity.Medium : Severity.Info, "LAPS",
                joined ? "Etki alanı üyesi makinede LAPS (eski veya Windows LAPS) ilkesi bulunamadı." : "LAPS ilkesi yok; makine bir etki alanına üye değil (bilgi amaçlı)."));
        }

        foreach (var (svc, sev) in new[] { ("LanmanServer", Severity.Medium), ("LanmanWorkstation", Severity.Low) })
        {
            var key = $@"SYSTEM\CurrentControlSet\Services\{svc}\Parameters";
            var req = RegRead.Int(Registry.LocalMachine, key, "RequireSecuritySignature");
            if (req != 1)
                ctx.Add(Rules.Make("HARD-SMB-SIGNING", sev, @"HKLM\" + key + @"\RequireSecuritySignature", $"{svc}: RequireSecuritySignature={req?.ToString() ?? "tanımsız"}"));
        }
    }
}

public static class StartupChecks
{
    public static void Run(CheckContext ctx)
    {
        var dir = Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup);
        if (!string.IsNullOrEmpty(dir) && ctx.Probe.Dir(dir) is { Writable: true } v)
            ctx.Add(Rules.Make("STARTUP-WRITABLE", Severity.High, dir, ctx.Probe.Describe(v), "Oturum açan her kullanıcı"));
    }
}
