using Crypton.PrivEscCheck.Core;

namespace Crypton.PrivEscCheck.Tests;

public class AclClassifierTests
{
    private const string Me = "S-1-5-21-1-2-3-1001";
    private static readonly HashSet<string> Low = AclClassifier.LowPrivPrincipals(new[] { Me, "S-1-5-32-544", "S-1-5-32-545" });

    [Fact]
    public void PrincipalSet_ExcludesAdminsAndSystem_IncludesWellKnownLowPriv()
    {
        Assert.Contains(Me, Low);
        Assert.Contains("S-1-5-11", Low);
        Assert.Contains("S-1-1-0", Low);
        Assert.DoesNotContain("S-1-5-32-544", Low);
        Assert.DoesNotContain("S-1-5-18", AclClassifier.LowPrivPrincipals(new[] { "S-1-5-18" }));
    }

    [Fact]
    public void UsersModify_IsWritable()
    {
        var v = AclClassifier.Evaluate(new[] { new Ace("S-1-5-32-545", true, 0x1301BF) }, Low, AclClassifier.FileModify);
        Assert.True(v.Writable);
        Assert.Equal("S-1-5-32-545", v.Sid);
    }

    [Fact]
    public void AdminsAndSystemFullControl_NotWritable()
    {
        var aces = new[] { new Ace("S-1-5-32-544", true, 0x1F01FF), new Ace("S-1-5-18", true, 0x1F01FF), new Ace("S-1-5-32-545", true, 0x1200A9) };
        Assert.False(AclClassifier.Evaluate(aces, Low, AclClassifier.FileModify).Writable);
    }

    [Fact]
    public void DenyAce_OverridesAllow()
    {
        var aces = new[] { new Ace("S-1-1-0", true, 0x2), new Ace(Me, false, 0x2) };
        Assert.False(AclClassifier.Evaluate(aces, Low, AclClassifier.DirCreateFile).Writable);
    }

    [Fact]
    public void InheritOnlyAce_Ignored_GenericAllCounted()
    {
        Assert.False(AclClassifier.Evaluate(new[] { new Ace("S-1-5-11", true, 0x1F01FF, InheritOnly: true) }, Low, AclClassifier.FileModify).Writable);
        Assert.True(AclClassifier.Evaluate(new[] { new Ace(Me, true, AclClassifier.GenericAll) }, Low, AclClassifier.FileModify).Writable);
    }

    [Fact]
    public void RootAppendDataOnly_CannotCreateFile_ButCanCreateSubdir()
    {
        var aces = new[] { new Ace("S-1-5-11", true, 0x4 | 0x100000) };
        Assert.False(AclClassifier.Evaluate(aces, Low, AclClassifier.DirCreateFile).Writable);
        Assert.True(AclClassifier.Evaluate(aces, Low, AclClassifier.DirCreateSubdir).Writable);
    }

    [Fact]
    public void ServiceMask_QueryStatusOnly_NotWeak_ChangeConfigWeak()
    {
        Assert.False(AclClassifier.Evaluate(new[] { new Ace("S-1-5-11", true, 0x4 | 0x10 | 0x20 | 0x1 | 0x80 | 0x20000) }, Low, AclClassifier.ServiceChange).Writable);
        var v = AclClassifier.Evaluate(new[] { new Ace("S-1-5-11", true, 0x2) }, Low, AclClassifier.ServiceChange);
        Assert.True(v.Writable);
        Assert.Contains("SERVICE_CHANGE_CONFIG", AclClassifier.RightsText(v.Rights, service: true));
    }
}

public class UnquotedPathTests
{
    [Fact]
    public void Candidates_ForUnquotedPathWithSpaces()
    {
        var c = UnquotedPath.Candidates(@"C:\Program Files\My App\svc.exe -k run");
        Assert.Equal(new[] { @"C:\Program.exe", @"C:\Program Files\My.exe" }, c.Select(x => x.Candidate));
        Assert.Equal(new[] { @"C:\", @"C:\Program Files\" }, c.Select(x => x.Dir));
    }

    [Theory]
    [InlineData("\"C:\\Program Files\\My App\\svc.exe\"")]
    [InlineData(@"C:\Windows\System32\svchost.exe -k netsvcs")]
    [InlineData(@"C:\Tools\svc.exe -arg with spaces")]
    [InlineData("")]
    public void NoCandidates_WhenQuotedOrNoSpaceInExePath(string p) => Assert.Empty(UnquotedPath.Candidates(p));

    [Fact]
    public void WritableIntermediate_Detected()
    {
        var w = UnquotedPath.WritableIntermediates(@"C:\Program Files\Vendor Tool\bin\svc.exe", d => d == @"C:\Program Files\");
        Assert.Equal(new[] { @"C:\Program Files\" }, w);
        Assert.Empty(UnquotedPath.WritableIntermediates(@"C:\Program Files\Vendor Tool\bin\svc.exe", _ => false));
    }
}

public class RegistryLogicTests
{
    [Fact]
    public void AlwaysInstallElevated_RequiresBothHives()
    {
        Assert.Equal(Severity.High, AlwaysInstallElevated.Evaluate(1, 1, out var id));
        Assert.Equal("REG-AIE", id);
        Assert.Equal(Severity.Low, AlwaysInstallElevated.Evaluate(1, null, out id));
        Assert.Equal("REG-AIE-PARTIAL", id);
        Assert.Equal(Severity.Low, AlwaysInstallElevated.Evaluate(0, 1, out _));
        Assert.Null(AlwaysInstallElevated.Evaluate(null, null, out _));
        Assert.Null(AlwaysInstallElevated.Evaluate(0, 0, out _));
    }

    [Fact]
    public void PrivilegeRisk_MapsKnownPrivileges()
    {
        foreach (var p in new[] { "SeImpersonatePrivilege", "SeAssignPrimaryTokenPrivilege", "SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege", "SeDebugPrivilege", "SeLoadDriverPrivilege" })
            Assert.Equal(Severity.High, PrivilegeRisk.Assess(p, elevated: false)!.Value.Severity);
        Assert.Null(PrivilegeRisk.Assess("SeChangeNotifyPrivilege", false));
        Assert.Null(PrivilegeRisk.Assess("SeShutdownPrivilege", false));
        Assert.Equal(Severity.Info, PrivilegeRisk.Assess("SeDebugPrivilege", elevated: true)!.Value.Severity);
    }
}

public class RegistryPathsTests
{
    [Fact]
    public void TryBuildRegeditLastKey_ValuePath_UsesParentKey()
    {
        Assert.True(RegistryPaths.TryBuildRegeditLastKey(
            @"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\RequireSecuritySignature",
            out var key));
        Assert.Equal(@"Computer\HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", key);
    }

    [Fact]
    public void TryBuildRegeditLastKey_CombinedHive_UsesFirst()
    {
        Assert.True(RegistryPaths.TryBuildRegeditLastKey(
            @"HKLM+HKCU\Software\Policies\Microsoft\Windows\Installer",
            out var key));
        Assert.StartsWith(@"Computer\HKEY_LOCAL_MACHINE\", key);
        Assert.Contains(@"Software\Policies\Microsoft\Windows", key);
    }

    [Fact]
    public void LooksLikeRegistryTarget_DetectsPrefixes()
    {
        Assert.True(RegistryPaths.LooksLikeRegistryTarget(@"HKLM\SOFTWARE\x"));
        Assert.False(RegistryPaths.LooksLikeRegistryTarget(@"C:\Windows\System32"));
    }
}

public class SavedCredentialsTests
{
    [Fact]
    public void Remediation_ExplainsWhereAndCmdkey()
    {
        var text = SavedCredentials.BuildRemediation(new[] { new SavedCredentialEntry("TERMSRV/demo", 2) });
        Assert.Contains("Win+R", text);
        Assert.Contains("cmd", text, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("PowerShell", text, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("cmdkey /list", text);
        Assert.Contains("cmdkey /delete:TERMSRV/demo", text);
    }

    [Fact]
    public void Evidence_IncludesConcreteSecrets()
    {
        var creds = new[]
        {
            new SavedCredentialEntry("TERMSRV/a", 2, @"CORP\kullanici", "P@ssw0rd!"),
            new SavedCredentialEntry("gh:github.com", 1, "outysles", null, "erişim reddedildi"),
        };
        var e = SavedCredentials.BuildEvidence(creds);
        Assert.Contains("2 kayıtlı", e);
        Assert.Contains("1 etki alanı", e);
        Assert.Contains("1 parolası okundu", e);
        Assert.Contains("TERMSRV/a", e);
        Assert.Contains("kullanıcı: CORP\\kullanici", e);
        Assert.Contains("parola: P@ssw0rd!", e);
        Assert.Contains("parola okunamadı", e);
    }

    [Fact]
    public void CredSaved_Rule_Remediation_HasGuidance()
    {
        var r = Rules.All["CRED-SAVED"];
        Assert.Contains("Win+R", r.Remediation);
        Assert.Contains("cmdkey /delete:", r.Remediation);
    }
}

public class CredentialDetectorTests
{
    private const string Groups = """
        <?xml version="1.0" encoding="utf-8"?>
        <Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
          <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="LocalAdmin" changed="2014-01-01 10:00:00" uid="{X}">
            <Properties action="U" newName="" fullName="" description="" cpassword="j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw" changeLogon="0" noChange="1" neverExpires="1" acctDisabled="0" userName="LocalAdmin"/>
          </User>
          <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="Other" uid="{Y}">
            <Properties action="U" cpassword="" userName="Other"/>
          </User>
        </Groups>
        """;

    [Fact]
    public void Gpp_FindsOnlyNonEmptyCpassword_WithoutDecrypting()
    {
        var hits = GppDetector.Find(Groups);
        var h = Assert.Single(hits);
        Assert.Equal("User", h.Element);
        Assert.Equal("LocalAdmin", h.UserName);
        Assert.DoesNotContain("j1Uyj3", h.ToString());
    }

    [Fact]
    public void Gpp_InvalidXml_NoHits() => Assert.Empty(GppDetector.Find("<Groups><User cpassword=\"x\""));

    [Fact]
    public void Unattend_DetectsRealPassword_IgnoresDeleted()
    {
        const string real = "<unattend><AutoLogon><Password><Value>UABhAHMAcwA=</Value><PlainText>false</PlainText></Password></AutoLogon></unattend>";
        const string deleted = "<unattend><AdministratorPassword><Value>*SENSITIVE*DATA*DELETED*</Value></AdministratorPassword></unattend>";
        const string none = "<unattend><ComputerName>PC1</ComputerName></unattend>";
        Assert.True(UnattendDetector.HasCredential(real));
        Assert.False(UnattendDetector.HasCredential(deleted));
        Assert.False(UnattendDetector.HasCredential(none));
        Assert.True(UnattendDetector.HasCredential("[GuiUnattended]\r\nAdminPassword=\"Secret1\"\r\n"));
        Assert.False(UnattendDetector.HasCredential("[GuiUnattended]\r\nAdminPassword=*\r\n"));
    }

    [Fact]
    public void ScriptRefs_FindsScriptsInArguments()
    {
        var s = ScriptRefs.Find(@"powershell.exe -File ""C:\Ops Scripts\backup.ps1"" -x & cmd /c C:\tools\run.bat");
        Assert.Equal(new[] { @"C:\Ops Scripts\backup.ps1", @"C:\tools\run.bat" }, s);
        Assert.Empty(ScriptRefs.Find(@"C:\Windows\System32\svchost.exe -k netsvcs"));
    }
}

public class ScoringTests
{
    [Theory]
    [InlineData(null, false, Severity.High)]
    [InlineData("LocalSystem", false, Severity.High)]
    [InlineData("S-1-5-18", false, Severity.High)]
    [InlineData("NT AUTHORITY\\SYSTEM", true, Severity.Medium)]
    [InlineData("NT AUTHORITY\\LocalService", false, Severity.Medium)]
    [InlineData("NT AUTHORITY\\NetworkService", true, Severity.Low)]
    [InlineData(".\\svc_backup", false, Severity.Low)]
    public void ForWritable(string? account, bool indirect, Severity expected) => Assert.Equal(expected, Scoring.ForWritable(account, indirect));

    [Fact]
    public void Rules_Catalog_Complete()
    {
        foreach (var r in Rules.All.Values)
        {
            Assert.False(string.IsNullOrWhiteSpace(r.Rationale), r.Id);
            Assert.False(string.IsNullOrWhiteSpace(r.Remediation), r.Id);
            Assert.Contains(r.Category, Categories.All);
        }
        var f = Rules.Make("SVC-UNQUOTED", Severity.High, @"C:\A B\c.exe", "e", "LocalSystem");
        Assert.Equal("T1574.009", f.Mitre);
        Assert.Equal(Categories.Service, f.Category);
    }

    [Fact]
    public void Sort_HighFirst()
    {
        var list = Scanner.Sort(new[] { Rules.Make("HARD-LAPS", Severity.Info, "LAPS", ""), Rules.Make("REG-AIE", Severity.High, "x", ""), Rules.Make("HARD-LSA-PPL", Severity.Medium, "y", "") });
        Assert.Equal(new[] { Severity.High, Severity.Medium, Severity.Info }, list.Select(f => f.Severity));
    }
}

public class AllowlistTests
{
    private static Finding F(string id, string target) => Rules.Make(id, Severity.High, target, "");

    [Fact]
    public void ExactRuleAndTargetPrefix()
    {
        var r = new AllowRule { RuleId = "SVC-DIR-WRITABLE", Target = @"C:\Program Files\Vendor" };
        Assert.True(Allowlist.Matches(r, F("SVC-DIR-WRITABLE", @"C:\Program Files\Vendor\bin")));
        Assert.False(Allowlist.Matches(r, F("SVC-DIR-WRITABLE", @"C:\Program Files\VendorEvil\bin")));
        Assert.False(Allowlist.Matches(r, F("SVC-BIN-WRITABLE", @"C:\Program Files\Vendor\bin")));
    }

    [Fact]
    public void RuleOnly_And_EmptyRuleMatchesNothing()
    {
        Assert.True(Allowlist.Matches(new AllowRule { RuleId = "HARD-LAPS" }, F("HARD-LAPS", "LAPS")));
        Assert.False(Allowlist.Matches(new AllowRule { RuleId = "*", Target = "" }, F("HARD-LAPS", "LAPS")));
        Assert.False(Allowlist.Matches(new AllowRule(), F("HARD-LAPS", "LAPS")));
        Assert.True(Allowlist.Matches(new AllowRule { RuleId = "*", Target = "LAPS" }, F("HARD-LAPS", "LAPS")));
    }

    [Fact]
    public void BuildRows_AppliesAllowlistAndBaseline()
    {
        var scan = new ScanResult { Findings = { F("REG-AIE", "a"), F("HARD-LAPS", "LAPS"), F("PATH-WRITABLE", @"C:\x") } };
        var baseline = new ScanResult { Findings = { F("PATH-WRITABLE", @"c:\X") } };
        var allow = new Allowlist { Rules = { new AllowRule { RuleId = "HARD-LAPS" } } };
        var rows = Scanner.BuildRows(scan, baseline, true, allow);
        Assert.Equal(new[] { "REG-AIE" }, rows.Select(r => r.RuleId));
        Assert.Equal(3, Scanner.BuildRows(scan, baseline, false, null).Count);
    }
}

public class ReportTests
{
    [Theory]
    [InlineData("=cmd|' /C calc'!A0", "\"'=cmd|' /C calc'!A0\"")]
    [InlineData("+1", "\"'+1\"")]
    [InlineData("-2", "\"'-2\"")]
    [InlineData("@SUM(A1)", "\"'@SUM(A1)\"")]
    [InlineData("a\"b", "\"a\"\"b\"")]
    [InlineData(null, "\"\"")]
    public void CsvCell_IsInjectionSafe(string? input, string expected) => Assert.Equal(expected, Reports.CsvCell(input));

    [Fact]
    public void Reports_RenderAllFormats_AndEscapeHtml()
    {
        var scan = new ScanResult { Machine = "PC", User = "u", TakenAt = new DateTime(2026, 1, 1) };
        var f = Rules.Make("SVC-BIN-WRITABLE", Severity.High, @"C:\x\<script>.exe", "=evil", "LocalSystem");
        var d = new ReportData { Scan = scan, Items = { f } };
        Assert.Contains("'=evil", Reports.ToCsv(d));
        Assert.Contains("&lt;script&gt;", Reports.ToHtml(d));
        Assert.DoesNotContain("<script>", Reports.ToHtml(d));
        Assert.Contains("SVC-BIN-WRITABLE", Reports.ToMarkdown(d));
        Assert.Contains("\"RuleId\": \"SVC-BIN-WRITABLE\"", Reports.ToJson(d));
    }
}

public class CliTests
{
    [Fact]
    public void Parse_ScanAndReports()
    {
        var o = Cli.Parse(new[] { "--scan", "--report", "a.html", "--report", "b.csv", "--no-allowlist" }, out var err);
        Assert.Null(err);
        Assert.True(o!.Scan);
        Assert.Equal(2, o.Reports.Count);
        Assert.True(o.NoAllowlist);
    }

    [Fact]
    public void Parse_Errors()
    {
        Assert.Null(Cli.Parse(new[] { "--report", "x.exe" }, out var e1));
        Assert.Contains("uzantı", e1);
        Assert.Null(Cli.Parse(new[] { "--bogus" }, out var e2));
        Assert.Contains("Bilinmeyen", e2);
        Assert.Null(Cli.Parse(new[] { "--baseline" }, out _));
        Assert.True(Cli.Parse(new[] { "--report", "r.md" }, out _)!.Scan);
    }

    [Fact]
    public void Run_ExitCodes_ReflectHighFindings()
    {
        var dir = Path.Combine(Path.GetTempPath(), "pe-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var report = Path.Combine(dir, "r.csv");
            var high = new ScanResult { Findings = { Rules.Make("REG-AIE", Severity.High, "x", "") } };
            var low = new ScanResult { Findings = { Rules.Make("HARD-LAPS", Severity.Info, "LAPS", "") } };
            var o = Cli.Parse(new[] { "--scan", "--no-allowlist", "--report", report }, out _)!;
            Assert.Equal(Cli.ExitHighFindings, Cli.Run(o, TextWriter.Null, () => high));
            Assert.True(File.Exists(report));
            Assert.Equal(Cli.ExitOk, Cli.Run(o, TextWriter.Null, () => low));
            Assert.Equal(Cli.ExitOk, Cli.Run(new CliOptions { Help = true }, TextWriter.Null, () => high));
            Assert.Equal(Cli.ExitError, Cli.Run(new CliOptions { Scan = true }, TextWriter.Null, () => throw new InvalidOperationException("x")));
        }
        finally { Directory.Delete(dir, true); }
    }
}
