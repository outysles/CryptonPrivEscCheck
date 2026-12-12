using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using Crypton.PrivEscCheck.Core;

namespace Crypton.PrivEscCheck.App.Services;

/// <summary>İzin listesi kurallarını düzenleyen pencere. Yalnızca uygulamanın kendi allowlist.json dosyası değişir.</summary>
public static class AllowlistEditor
{
    public static void Show(Allowlist allow)
    {
        var w = new Window
        {
            Title = "İzin listesi",
            Width = 820,
            Height = 520,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Owner = Application.Current.MainWindow,
            ShowInTaskbar = false,
            Style = (Style)Application.Current.FindResource("CryptonWindow"),
        };
        var rules = new ObservableCollection<AllowRule>(allow.Rules);
        var root = new DockPanel { Margin = new Thickness(20) };

        var hint = new TextBlock
        {
            Text = "Eşleşen bulgular listede ve raporlarda gizlenir (kabul edilmiş risk). Kural boş/\"*\" = tüm kurallar; hedef boş = tüm hedefler; hedef klasör sınırında önek olarak eşleşir. İkisi birden boş olamaz.",
            Style = (Style)Application.Current.FindResource("Hint"),
            Margin = new Thickness(0, 0, 0, 10),
        };
        DockPanel.SetDock(hint, Dock.Top);
        root.Children.Add(hint);

        var add = new Grid { Margin = new Thickness(0, 10, 0, 0) };
        add.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(220) });
        add.ColumnDefinitions.Add(new ColumnDefinition());
        for (var i = 0; i < 3; i++) add.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        var rule = new ComboBox { ItemsSource = new[] { "*" }.Concat(Rules.All.Keys.OrderBy(k => k)).ToList(), SelectedIndex = 0, Margin = new Thickness(0, 0, 8, 0) };
        var target = new TextBox { Margin = new Thickness(0, 0, 8, 0) };
        var addBtn = new Button { Content = "Ekle", Style = (Style)Application.Current.FindResource("AccentButton") };
        var del = new Button { Content = "Seçili kuralı sil", Style = (Style)Application.Current.FindResource("DangerButton") };
        var close = new Button { Content = "Kapat", IsCancel = true, Margin = new Thickness(0) };
        Grid.SetColumn(target, 1);
        Grid.SetColumn(addBtn, 2);
        Grid.SetColumn(del, 3);
        Grid.SetColumn(close, 4);
        foreach (var c in new UIElement[] { rule, target, addBtn, del, close }) add.Children.Add(c);
        DockPanel.SetDock(add, Dock.Bottom);
        root.Children.Add(add);

        var grid = new DataGrid { ItemsSource = rules };
        grid.Columns.Add(new DataGridTextColumn { Header = "Kural", Binding = new Binding(nameof(AllowRule.RuleId)), Width = 200 });
        grid.Columns.Add(new DataGridTextColumn { Header = "Hedef öneki", Binding = new Binding(nameof(AllowRule.Target)), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        grid.Columns.Add(new DataGridTextColumn { Header = "Not", Binding = new Binding(nameof(AllowRule.Note)), Width = 140 });
        root.Children.Add(grid);

        addBtn.Click += (_, _) =>
        {
            var id = rule.SelectedItem as string ?? "*";
            if (id == "*" && string.IsNullOrWhiteSpace(target.Text)) { Shake.Flag(target); return; }
            rules.Add(new AllowRule { RuleId = id, Target = target.Text.Trim(), Note = DateTime.Now.ToString("yyyy-MM-dd") });
            target.Clear();
        };
        target.TextChanged += (_, _) => Shake.Clear(target);
        del.Click += (_, _) => { if (grid.SelectedItem is AllowRule r) rules.Remove(r); };
        close.Click += (_, _) => w.Close();

        w.Content = root;
        w.ShowDialog();
        allow.Rules = rules.ToList();
    }
}
