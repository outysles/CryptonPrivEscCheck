# Crypton PrivEsc Check

> Salt okunur yerel Windows yetki yükseltme yapılandırma denetimi — WinPEAS / PrivescCheck tarzı, yalnızca rapor.

![Crypton PrivEsc Check](docs/hero.jpg)

**Crypton PrivEsc Check**, yetkili iç değerlendirmeler için yerel yanlış yapılandırmaları (servis izinleri, AlwaysInstallElevated, Unquoted Path, zayıf ACL’ler, token ayrıcalıkları vb.) listeler. **Hiçbir şeyi sömürmez veya değiştirmez**; telemetri yoktur.

## Öne çıkanlar

- **Yalnızca rapor** — istismar yok, sistemde değişiklik yok
- **Yerel denetim** — hizmetler, görevler, kimlik bilgisi yüzeyi, sıkılaştırma
- **MITRE eşlemesi** — bulgular + düzeltme önerileri
- Türkçe WPF arayüz; yönetici / yönetici değil kapsam uyarısı
- HTML / Markdown / CSV rapor; CLI otomasyon

## Hızlı başlangıç

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
# → dist\CryptonPrivEscCheck.exe
```

Ayrıntılar: [docs/KULLANIM.md](docs/KULLANIM.md)

## Yetkili kullanım

Yalnızca size ait uçlarda veya yazılı yetkiyle çalıştırın.
