# Crypton PrivEsc Check

Yetkili iç değerlendirmeler için **salt okunur** yerel Windows yetki yükseltme yapılandırma hatası denetleyicisi (WinPEAS / PrivescCheck benzeri, ancak yalnızca raporlayıcı). Hiçbir şeyi sömürmez veya değiştirmez; telemetri yoktur.

![Ana ekran](docs/screenshots/main.png)

- Hizmetler (yazılabilir ikili/klasör/DLL/betik, tırnaksız yol, zayıf hizmet DACL'i, yazılabilir kayıt anahtarı)
- Kayıt defteri (AlwaysInstallElevated, yazılabilir Run anahtarları ve hassas anahtarlar)
- Sistem PATH'i ve DLL hijack klasörleri, zamanlanmış görevler, ortak Başlangıç klasörü
- Belirteç ayrıcalıkları (SeImpersonate, SeBackup, SeDebug…)
- Kimlik bilgisi kalıntıları (unattend, GPP cpassword, autologon, kayıtlı kimlik bilgileri) — değerler gösterilmez
- Sıkılaştırma (UAC, RunAsPPL, WDigest, Credential Guard, LAPS, SMB imzalama)
- Seviye, gerekçe, düzeltme, MITRE; Authenticode; izin listesi; referans; HTML/MD/CSV/JSON rapor; CLI

Ayrıntılar: [docs/KULLANIM.md](docs/KULLANIM.md)

## Derleme

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1   # test + dist\CryptonPrivEscCheck.exe
.\release.ps1 "Değişiklik notu"                        # GitHub sürümü
```

WPF / .NET 10, `net10.0-windows10.0.17763.0`, self-contained tek EXE (win-x64). Logo: `assets/logo.svg`, ikon: `assets/make-icon.ps1`.
