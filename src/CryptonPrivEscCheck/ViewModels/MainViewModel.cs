using System.Collections.ObjectModel;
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
    private List<Finding> _rows = new();
    private Finding? _selected;
    private bool _busy;
    private string _status = "Hazır.";
    private string _search = "";
    private string _category = AllCategories;
    private string _minSeverity = "Tümü";

    public MainViewModel()
    {
        Elevated = Scanner.IsElevated();
        View = CollectionViewSource.GetDefaultView(_rows);

        ScanCommand = new AsyncCommand(ScanAsync, () => !IsBusy);
        ExportReportCommand = new RelayCommand(ExportReport, () => _scan != null);
        RestartAdminCommand = new RelayCommand(RestartAsAdmin);
        ShowWarningsCommand = new RelayCommand(ShowWarnings, () => _scan?.Warnings.Count > 0);
        OpenLocationCommand = new RelayCommand(OpenLocation, () => LocationPath != null || RegistryKeyPath != null);
        CopyTargetCommand = new RelayCommand(() => Copy(Selected?.Target), () => Selected != null);
        CopyEvidenceCommand = new RelayCommand(() => Copy(Selected == null ? null : $"{Selected.Title}\n{Selected.Target}\n{Selected.Evidence}\nDüzeltme: {Selected.Remediation}"), () => Selected != null);
        DeleteSavedCredentialCommand = new RelayCommand(DeleteSavedCredential, o => !IsBusy && o is SavedCredentialEntry);
        DeleteAllSavedCredentialsCommand = new RelayCommand(DeleteAllSavedCredentials, () => !IsBusy && SavedCredentialsList.Count > 0);
        RefreshSavedCredentialsCommand = new RelayCommand(RefreshSavedCredentialsList, () => ShowSavedCredentials && !IsBusy);
    }

    public ICommand ScanCommand { get; }
    public ICommand ExportReportCommand { get; }
    public ICommand RestartAdminCommand { get; }
    public ICommand ShowWarningsCommand { get; }
    public ICommand OpenLocationCommand { get; }
    public ICommand CopyTargetCommand { get; }
    public ICommand CopyEvidenceCommand { get; }
    public ICommand DeleteSavedCredentialCommand { get; }
    public ICommand DeleteAllSavedCredentialsCommand { get; }
    public ICommand RefreshSavedCredentialsCommand { get; }

    public ObservableCollection<SavedCredentialEntry> SavedCredentialsList { get; } = new();

    public ICollectionView View { get; private set; }
    public bool Elevated { get; }
    public string ElevationText => Elevated ? "Yönetici olarak çalışıyor — tam kapsam" : "Yönetici değil — kısıtlı kapsam";

    public bool IsBusy
    {
        get => _busy;
        private set { if (Set(ref _busy, value)) CommandManager.InvalidateRequerySuggested(); }
    }

    public string Status { get => _status; private set => Set(ref _status, value); }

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
        set
        {
            if (Set(ref _selected, value))
            {
                Raise(nameof(HasSelection));
                Raise(nameof(BinaryInfo));
                Raise(nameof(ShowSavedCredentials));
                Raise(nameof(ShowRegistryAction));
                Raise(nameof(OpenLocationLabel));
                Raise(nameof(OpenLocationToolTip));
                RefreshSavedCredentialsList();
                CommandManager.InvalidateRequerySuggested();
            }
        }
    }

    public bool HasSelection => _selected != null;

    public bool ShowSavedCredentials => _selected?.RuleId == "CRED-SAVED";

    public bool ShowRegistryAction => RegistryKeyPath != null;

    public string OpenLocationLabel => ShowRegistryAction ? "Kayıt defterini aç" : "Konumu aç";

    public string OpenLocationToolTip => ShowRegistryAction
        ? "Hedef anahtarı seçili olarak regedit'i yönetici olarak aç"
        : "Dosya veya klasör konumunu Explorer'da aç";

    public string? BinaryInfo
    {
        get
        {
            var parts = new[] { _selected?.BinaryPath, _selected?.Signature }.Where(s => !string.IsNullOrWhiteSpace(s)).ToList();
            return parts.Count == 0 ? null : string.Join(" · ", parts);
        }
    }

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
            Items = View.Cast<Finding>().ToList(),
        }, dlg.FileName);
        Status = "Rapor yazıldı: " + dlg.FileName;
    }

    private void Rebuild()
    {
        if (_scan == null) return;
        _rows = Scanner.BuildRows(_scan, null, false, null);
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
            if (t == null || RegistryPaths.LooksLikeRegistryTarget(t)) return null;
            try { return File.Exists(t) || Directory.Exists(t) ? t : null; } catch { return null; }
        }
    }

    /// <summary>regedit LastKey için Computer\HKEY_... yolu; değer adı varsa üst anahtar.</summary>
    private string? RegistryKeyPath => RegistryPaths.TryBuildRegeditLastKey(Selected?.Target, out var key) ? key : null;

    private void OpenLocation()
    {
        if (RegistryKeyPath is { } regKey)
        {
            OpenRegistryEditor(regKey);
            return;
        }

        var p = LocationPath;
        if (p == null) return;
        if (File.Exists(p)) Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{p}\"") { UseShellExecute = true });
        else Process.Start(new ProcessStartInfo("explorer.exe", $"\"{p}\"") { UseShellExecute = true });
    }

    private void OpenRegistryEditor(string lastKey)
    {
        try
        {
            using (var k = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Applets\Regedit"))
                k?.SetValue("LastKey", lastKey);
        }
        catch
        {
            Status = "LastKey yazılamadı; regedit yine de açılacak.";
        }

        try
        {
            Process.Start(new ProcessStartInfo("regedit.exe")
            {
                UseShellExecute = true,
                Verb = "runas",
            });
            Status = "Kayıt defteri yönetici olarak açılıyor…";
        }
        catch (Win32Exception)
        {
            Status = "Kayıt defteri yükseltmesi iptal edildi.";
        }
        catch (Exception ex)
        {
            Dialogs.Info("Açılamadı", "regedit başlatılamadı: " + ex.Message, error: true);
            Status = "regedit açılamadı.";
        }
    }

    private void Copy(string? s)
    {
        if (string.IsNullOrEmpty(s)) return;
        try { Clipboard.SetText(s); Status = "Panoya kopyalandı."; } catch { Status = "Pano kullanılamadı."; }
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

    private void RefreshSavedCredentialsList()
    {
        SavedCredentialsList.Clear();
        if (!ShowSavedCredentials) return;
        foreach (var c in SavedCredentials.List())
            SavedCredentialsList.Add(c);
        CommandManager.InvalidateRequerySuggested();
        Raise(nameof(ShowSavedCredentials));
    }

    private void DeleteSavedCredential(object? parameter)
    {
        if (parameter is not SavedCredentialEntry entry) return;
        var proof = entry.HasSecret
            ? $"Kullanıcı: {entry.UserDisplay}\nParola: {entry.Secret}"
            : $"Kullanıcı: {entry.UserDisplay}\nParola: {entry.SecretDisplay}";
        if (!Dialogs.Confirm(
                "Kimlik bilgisini sil",
                "Bu kayıtlı kimlik bilgisi silinecek:",
                confirmText: "Sil",
                danger: true,
                highlight: $"{entry.Target}\n{proof}",
                highlightCaption: entry.TypeLabel,
                note: "Yalnızca geçerli kullanıcının Credential Manager kaydı kaldırılır."))
            return;

        if (!SavedCredentials.TryDelete(entry.Target, entry.Type, out var error))
        {
            Dialogs.Info("Silinemedi", error ?? "Bilinmeyen hata.", error: true);
            Status = "Kimlik bilgisi silinemedi.";
            RefreshSavedCredentialsList();
            return;
        }

        Status = "Silindi: " + entry.Target;
        ApplySavedCredentialsAfterChange();
    }

    private void DeleteAllSavedCredentials()
    {
        var count = SavedCredentialsList.Count;
        if (count == 0) return;
        if (!Dialogs.Confirm(
                "Tümünü sil",
                "Credential Manager'daki kayıtlı kimlik bilgileri silinecek:",
                confirmText: "Tümünü sil",
                danger: true,
                requireCheck: "Gereksiz kayıtları silmek istediğimi onaylıyorum",
                highlight: $"{count} kayıt",
                highlightCaption: "Toplam",
                note: "Bu işlem geri alınamaz. Listedeki kayıtlar ve okunan parolalar silinir."))
            return;

        var ok = 0;
        var fail = 0;
        string? lastError = null;
        foreach (var entry in SavedCredentialsList.ToList())
        {
            if (SavedCredentials.TryDelete(entry.Target, entry.Type, out var error)) ok++;
            else { fail++; lastError = error; }
        }

        Status = fail == 0
            ? $"{ok} kimlik bilgisi silindi."
            : $"{ok} silindi, {fail} başarısız" + (lastError != null ? $": {lastError}" : ".");
        if (fail > 0)
            Dialogs.Info("Kısmi sonuç", Status, error: true);
        ApplySavedCredentialsAfterChange();
    }

    private void ApplySavedCredentialsAfterChange()
    {
        var live = SavedCredentials.List();
        var finding = _selected?.RuleId == "CRED-SAVED" ? _selected : _rows.FirstOrDefault(f => f.RuleId == "CRED-SAVED");
        if (finding == null)
        {
            RefreshSavedCredentialsList();
            return;
        }

        if (live.Count == 0)
        {
            _rows.Remove(finding);
            _scan?.Findings.RemoveAll(f => f.RuleId == "CRED-SAVED" && f.Target == finding.Target);
            if (ReferenceEquals(_selected, finding)) Selected = null;
            else RefreshSavedCredentialsList();
            View.Refresh();
            RaiseSummary();
            Status = "Kayıtlı kimlik bilgisi kalmadı; bulgu kaldırıldı.";
            return;
        }

        finding.Evidence = SavedCredentials.BuildEvidence(live);
        finding.Remediation = SavedCredentials.BuildRemediation(live);
        finding.Severity = live.Any(c => c.IsDomainPassword) ? Severity.Medium : Severity.Low;

        // Finding INotifyPropertyChanged uygulamıyor; ayrıntı paneli için yeniden bağla.
        if (ReferenceEquals(_selected, finding))
        {
            _selected = null;
            Raise(nameof(Selected));
            _selected = finding;
            Raise(nameof(Selected));
            Raise(nameof(HasSelection));
            Raise(nameof(BinaryInfo));
            Raise(nameof(ShowSavedCredentials));
        }

        SavedCredentialsList.Clear();
        foreach (var c in live) SavedCredentialsList.Add(c);
        CommandManager.InvalidateRequerySuggested();
        View.Refresh();
        RaiseSummary();
    }
}
