using Crypton.PrivEscCheck.Core;

namespace Crypton.PrivEscCheck.Tests;

/// <summary>Yerel, salt okunur duman testleri: erişim reddi hata sayılmaz.</summary>
public class SmokeTests
{
    [Fact]
    public void ServiceChecks_RunWithoutThrowing()
    {
        var ctx = new CheckContext { Probe = Probe.ForCurrentUser(), Elevated = Scanner.IsElevated() };
        ServiceChecks.Run(ctx);
        Assert.True(ctx.Findings.Count >= 0);
        Assert.All(ctx.Findings, f => Assert.True(Rules.All.ContainsKey(f.RuleId)));
    }

    [Fact]
    public void Probe_System32_NotWritableByLowPriv()
    {
        var probe = Probe.ForCurrentUser();
        var sys32 = Environment.GetFolderPath(Environment.SpecialFolder.System);
        var v = probe.Dir(sys32);
        if (v != null) Assert.False(v.Writable);
        var temp = Path.GetTempPath();
        Assert.True(probe.Dir(temp)?.Writable ?? true);
    }

    [Fact]
    public void TokenAndHardeningChecks_Run()
    {
        var ctx = new CheckContext { Probe = Probe.ForCurrentUser(), Elevated = Scanner.IsElevated() };
        TokenChecks.Run(ctx);
        HardeningChecks.Run(ctx);
        Assert.All(ctx.Findings, f => Assert.False(string.IsNullOrEmpty(f.Remediation)));
    }
}
