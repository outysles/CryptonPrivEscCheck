using System.ComponentModel;
using System.Diagnostics;
using System.Windows;
using System.Windows.Data;
using System.Windows.Input;
using Crypton.PrivEscCheck.App.Mvvm;
using Crypton.PrivEscCheck.App.Services;
using Crypton.PrivEscCheck.Core;
using Microsoft.Win32;

namespace Crypton.PrivEscCheck.App.ViewModels;

public sealed class MainViewModel : ObservableObject
{
    public const string AllCategories = "Tüm kategoriler";

    private ScanResult? _scan;
    private ScanResult? _baseline;
    private List<Finding> _rows = new();
    private Finding? _selected;
    private bool _onlyNew;
    private bool _busy;
    private string _status = "Hazır.";
    private string _search = "";
    private string _category = AllCategories;
    private string _minSeverity = "Tümü";
    private readonly Allowlist _allow;

    public MainViewModel()
    {
        _allow = Storage.LoadAllowlist();
        Elevated = Scanner.IsElevated();
        View = CollectionViewSource.GetDefaultView(_rows);

        ScanCommand = new AsyncCommand(ScanAsync, () => !IsBusy);
        TakeBaselineCommand = new RelayCommand(TakeBaseline, () => !IsBusy && _scan != null);
        ClearBaselineCommand = new RelayCommand(ClearBaseline, () => _baseline != null && !IsBusy);
        ExportReportCommand = new RelayCommand(ExportReport, () => _scan != null);
        RestartAdminCommand = new RelayCommand(RestartAsAdmin);
        EditAllowlistCommand = new RelayCommand(EditAllowlist);
        ShowWarningsCommand = new RelayCommand(ShowWarnings, () => _scan?.Warnings.Count > 0);
        OpenLocationCommand = new RelayCommand(OpenLocation, () => LocationPath != null);
        CopyTargetCommand = new RelayCommand(() => Copy(Selected?.Target), () => Selected != null);
        CopyEvidenceCommand = new RelayCommand(() => Copy(Selected == null ? null : $"{Selected.Title}\n{Selected.Target}\n{Selected.Evidence}\nDüzeltme: {Selected.Remediation}"), () => Selected != null);
        AllowExactCommand = new RelayCommand(() => AddRule(Selected?.RuleId ?? "", Selected?.Target ?? ""), () => Selected != null);
        AllowRuleCommand = new RelayCommand(() => AddRule(Selected?.RuleId ?? "", ""), () => Selected != null);
    }

    public ICommand ScanCommand { get; }
    public ICommand TakeBaselineCommand { get; }
    public ICommand ClearBaselineCommand { get; }
    public ICommand ExportReportCommand { get; }
    public ICommand RestartAdminCommand { get; }
    public ICommand EditAllowlistCommand { get; }
    public ICommand ShowWarningsCommand { get; }
    public ICommand OpenLocationCommand { get; }
    public ICommand CopyTargetCommand { get; }
    public ICommand CopyEvidenceCommand { get; }
    public ICommand AllowExactCommand { get; }
    public ICommand AllowRuleCommand { get; }

    public ICollectionView View { get; private set; }
    public bool Elevated { get; }
    public string ElevationText => Elevated ? "Yönetici olarak çalışıyor — tam kapsam" : "Yönetici değil — kısıtlı kapsam";

    public bool IsBusy
    {
        get => _busy;
        private set { if (Set(ref _busy, value)) CommandManager.InvalidateRequerySuggested(); }
    }

    public string Status { get => _status; private set => Set(ref _status, value); }

    public bool HasBaseline => _baseline != null;
    public string BaselineText => _baseline == null
        ? ""
        : $"Referans: {_baseline.Machine}, {_baseline.TakenAt:yyyy-MM-dd HH:mm}, {_baseline.Findings.Count} bulgu";

    public bool OnlyNew
    {
        get => _onlyNew;
        set { if (Set(ref _onlyNew, value)) Rebuild(); }
    }

    public string SearchText
    {
        get => _search;
        set { if (Set(ref _search, value)) { View.Refresh(); RaiseSummary(); } }
    }

    public List<string> CategoryOptions { get; } = new[] { AllCategories }.Concat(Categories.All).ToList();

    public string SelectedCategory
    {
        get => _category;
        set { if (Set(ref _category, value)) { View.Refresh(); RaiseSummary(); } }
    }

    public List<string> SeverityOptions { get; } = new() { "Tümü", "Düşük ve üstü", "Orta ve üstü", "Yalnızca Yüksek" };

    public string MinSeverity
    {
        get => _minSeverity;
        set { if (Set(ref _minSeverity, value)) { View.Refresh(); RaiseSummary(); } }
    }

    public Finding? Selected
    {
        get => _selected;
        set { if (Set(ref _selected, value)) Raise(nameof(HasSelection)); }
    }

    public bool HasSelection => _selected != null;

    public string Summary
    {
        get
        {
            if (_scan == null) return "Henüz tarama yapılmadı.";
            var v = View.Cast<Finding>().ToList();
            return $"Gösterilen {v.Count} / {_scan.Findings.Count} bulgu — Yüksek {v.Count(r => r.Severity == Severity.High)}, " +
                   $"Orta {v.Count(r => r.Severity == Severity.Medium)}, Düşük {v.Count(r => r.Severity == Severity.Low)}, Bilgi {v.Count(r => r.Severity == Severity.Info)}";
        }
    }

    public bool HasScan => _scan != null;
    private int CountShown(Severity s) => _scan == null ? 0 : View.Cast<Finding>().Count(r => r.Severity == s);
    public string ShownText => _scan == null ? "Henüz tarama yapılmadı." : $"Gösterilen {View.Cast<Finding>().Count()} / {_scan.Findings.Count} bulgu";
    public int HighCount => CountShown(Severity.High);
    public int MediumCount => CountShown(Severity.Medium);
    public int LowCount => CountShown(Severity.Low);
    public int InfoCount => CountShown(Severity.Info);

    public string WarningsText => _scan == null || _scan.Warnings.Count == 0 ? "" : $"{_scan.Warnings.Count} uyarı (kapsam sınırları)";

    public void Start()
    {
        if (File.Exists(Storage.BaselinePath))
        {
            try { _baseline = Storage.LoadScan(Storage.BaselinePath); Raise(nameof(HasBaseline)); Raise(nameof(BaselineText)); }
            catch (Exception ex) { Status = "Kayıtlı referans okunamadı: " + ex.Message; }
        }
        ScanCommand.Execute(null);
    }

    private async Task ScanAsync()
    {
        IsBusy = true;
        try
        {
            var progress = new Progress<string>(s => Status = s);
            _scan = await Task.Run(() => Scanner.Scan(progress));
            Status = $"Tarama tamamlandı: {_scan.TakenAt:HH:mm:ss}, {_scan.Findings.Count} bulgu." + (Elevated ? "" : " Kısıtlı kapsam: tam sonuç için yönetici olarak yeniden başlatın.");
            Raise(nameof(WarningsText));
            Rebuild();
        }
        finally { IsBusy = false; }
    }

    private void TakeBaseline()
    {
        if (_scan == null) return;
        if (_baseline != null && !Dialogs.Confirm("Referans al", "Mevcut referansın yerine güncel tarama kaydedilecek. Devam edilsin mi?", "Referans al")) return;
        Storage.SaveScan(_scan, Storage.BaselinePath);
        _baseline = _scan;
        Raise(nameof(HasBaseline));
        Raise(nameof(BaselineText));
        Status = "Referans kaydedildi: " + Storage.BaselinePath;
        Rebuild();
    }

    private void ClearBaseline()
    {
        if (!Dialogs.Confirm("Referansı kaldır", "Referans bu uygulamanın veri klasöründen silinecek (sistemde başka hiçbir şey değişmez).", "Kaldır", danger: true)) return;
        try { File.Delete(Storage.BaselinePath); } catch { }
        _baseline = null;
        OnlyNew = false;
        Raise(nameof(HasBaseline));
        Raise(nameof(BaselineText));
        Rebuild();
    }

    private void ExportReport()
    {
        if (_scan == null) return;
        var dlg = new SaveFileDialog
        {
            Filter = "HTML rapor (*.html)|*.html|Markdown (*.md)|*.md|CSV (*.csv)|*.csv|JSON (*.json)|*.json",
            FileName = $"privesc-raporu-{_scan.Machine}-{_scan.TakenAt:yyyyMMdd-HHmm}",
        };
        if (dlg.ShowDialog() != true) return;
        Reports.Write(new ReportData
        {
            Scan = _scan,
            BaselineName = _baseline != null && _onlyNew ? "kayıtlı referans" : null,
            Items = View.Cast<Finding>().ToList(),
        }, dlg.FileName);
        Status = "Rapor yazıldı: " + dlg.FileName;
    }

    private void Rebuild()
    {
        if (_scan == null) return;
        _rows = Scanner.BuildRows(_scan, _baseline, _onlyNew, _allow);
        View = CollectionViewSource.GetDefaultView(_rows);
        View.Filter = Filter;
        Raise(nameof(View));
        RaiseSummary();
    }

    private void RaiseSummary()
    {
        foreach (var p in new[] { nameof(Summary), nameof(HasScan), nameof(ShownText), nameof(HighCount), nameof(MediumCount), nameof(LowCount), nameof(InfoCount) })
            Raise(p);
    }

    private bool Filter(object o)
    {
        if (o is not Finding f) return false;
        if (_category != AllCategories && f.Category != _category) return false;
        var min = _minSeverity switch { "Düşük ve üstü" => Severity.Low, "Orta ve üstü" => Severity.Medium, "Yalnızca Yüksek" => Severity.High, _ => Severity.Info };
        if (f.Severity < min) return false;
        if (string.IsNullOrWhiteSpace(_search)) return true;
        var q = _search.Trim();
        return new[] { f.Title, f.RuleId, f.Target, f.Evidence, f.Account, f.Category, f.Mitre }
            .Any(s => s?.Contains(q, StringComparison.OrdinalIgnoreCase) == true);
    }

    private string? LocationPath
    {
        get
        {
            var t = Selected?.BinaryPath ?? Selected?.Target;
            if (t == null) return null;
            try { return File.Exists(t) || Directory.Exists(t) ? t : null; } catch { return null; }
        }
    }

    private void OpenLocation()
    {
        var p = LocationPath;
        if (p == null) return;
        if (File.Exists(p)) Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{p}\"") { UseShellExecute = true });
        else Process.Start(new ProcessStartInfo("explorer.exe", $"\"{p}\"") { UseShellExecute = true });
    }

    private void Copy(string? s)
    {
        if (string.IsNullOrEmpty(s)) return;
        try { Clipboard.SetText(s); Status = "Panoya kopyalandı."; } catch { Status = "Pano kullanılamadı."; }
    }

    private void AddRule(string ruleId, string target)
    {
        if (ruleId.Length == 0) return;
        if (_allow.Rules.Any(r => r.RuleId.Equals(ruleId, StringComparison.OrdinalIgnoreCase) && r.Target.Equals(target, StringComparison.OrdinalIgnoreCase))) return;
        var what = target.Length == 0 ? $"{ruleId} kuralının TÜM bulguları" : $"{ruleId} — {target}";
        if (!Dialogs.Confirm("İzin listesine ekle", what + " listede gizlenecek (kabul edilmiş risk). Devam edilsin mi?", "Ekle")) return;
        _allow.Rules.Add(new AllowRule { RuleId = ruleId, Target = target, Note = $"{DateTime.Now:yyyy-MM-dd}" });
        Storage.SaveAllowlist(_allow);
        Status = "İzin listesine eklendi.";
        Rebuild();
    }

    private void EditAllowlist()
    {
        AllowlistEditor.Show(_allow);
        Storage.SaveAllowlist(_allow);
        Rebuild();
    }

    private void ShowWarnings()
    {
        if (_scan == null) return;
        Dialogs.Info("Uyarılar", string.Join("\n", _scan.Warnings.Select(w => "• " + w)));
    }

    private void RestartAsAdmin()
    {
        try
        {
            Process.Start(new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = true, Verb = "runas" });
            Application.Current.Shutdown();
        }
        catch (Win32Exception) { Status = "Yönetici yükseltmesi iptal edildi."; }
    }
}
