# Crypton PrivEsc Check

> Salt okunur yerel Windows yetki yükseltme yapılandırma denetimi — WinPEAS / PrivescCheck tarzı, yalnızca rapor.

![Ana ekran](docs/screenshots/main.png)

Yetkili iç değerlendirmeler için yerel yanlış yapılandırmaları (servis izinleri, AlwaysInstallElevated, Unquoted Path, zayıf ACL’ler vb.) listeler. **Hiçbir şeyi sömürmez veya değiştirmez**; telemetri yoktur.

## Öne çıkanlar

- Türkçe WPF arayüz, önem derecesi ve düzeltme önerileri
- Yönetici / yönetici değil kapsam uyarısı
- HTML / Markdown / CSV rapor
- CLI ile otomasyon desteği (bkz. kullanım kılavuzu)

## Hızlı başlangıç

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
# → dist\CryptonPrivEscCheck.exe
```

Ayrıntılar: [docs/KULLANIM.md](docs/KULLANIM.md)

## Yetkili kullanım

Yalnızca size ait uçlarda veya yazılı yetkiyle çalıştırın.
