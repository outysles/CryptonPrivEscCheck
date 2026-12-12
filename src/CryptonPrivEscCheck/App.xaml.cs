using System.Runtime.InteropServices;
using System.Text;
using System.Windows;
using Crypton.PrivEscCheck.App.Mvvm;
using Crypton.PrivEscCheck.App.Services;
using Crypton.PrivEscCheck.App.ViewModels;
using Crypton.PrivEscCheck.Core;

namespace Crypton.PrivEscCheck.App;

public static class Program
{
    [DllImport("kernel32.dll")]
    private static extern bool AttachConsole(int pid);

    [STAThread]
    public static int Main(string[] args)
    {
        if (args.Length > 0)
        {
            // Komut satırı modu: arayüz açılmaz; çıktı üst konsola (varsa) yazılır.
            AttachConsole(-1);
            var stdout = new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false)) { AutoFlush = true };
            var opt = Cli.Parse(args, out var error);
            if (opt == null)
            {
                stdout.WriteLine("Hata: " + error);
                stdout.WriteLine(Cli.Usage);
                return Cli.ExitError;
            }
            return Cli.Run(opt, stdout);
        }
        var app = new App();
        app.InitializeComponent();
        return app.Run();
    }
}

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        DispatcherUnhandledException += (_, args) =>
        {
            args.Handled = true;
            Dialogs.Info("Hata", args.Exception.Message, error: true);
        };
        AsyncCommand.ErrorHandler = ex => Dialogs.Info("Hata", ex.Message, error: true);
        var vm = new MainViewModel();
        var w = new MainWindow { DataContext = vm };
        MainWindow = w;
        w.Closed += (_, _) => Shutdown();
        w.Show();
        vm.Start();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        base.OnExit(e);
        // Arka plandaki tarama iş parçacıkları dahil süreç tamamen sonlanır.
        Environment.Exit(e.ApplicationExitCode);
    }
}
