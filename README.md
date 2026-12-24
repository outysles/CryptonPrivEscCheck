<p align="center">
  <img src="docs/readme-hero.png" alt="Crypton PrivEsc Check" width="100%">
</p>

# Crypton PrivEsc Check

> Yerel Windows yetki yükseltme yapılandırma denetimi

Crypton PrivEsc Check, yerel bir Windows makinesinde hizmet, kayıt defteri, PATH, zamanlanmış görev, belirteç ayrıcalığı, kimlik bilgisi kalıntısı ve sıkılaştırma ayarlarını tarar; yetki yükseltmeye açık yapılandırma hatalarını seviye, kanıt, MITRE ve düzeltmeyle raporlar.

## Öne çıkanlar

- **34 kural, 8 kategori:** hizmet, kayıt defteri, PATH/DLL, zamanlanmış görev, belirteç ayrıcalığı, kimlik bilgisi, sıkılaştırma, başlangıç klasörü
- **Her bulguda** seviye, hedef, kanıt, gerekçe, düzeltme ve MITRE ATT&CK
- **Çevrimdışı Authenticode** imza denetimi
- **Yönetici / değil kapsam uyarısı** ve gerekirse yönetici olarak yeniden başlatma
- **İzin listesi** ile kabul edilmiş riskleri gizleme; **referans** ile yalnızca yeni bulgular
- **Raporlar:** HTML, Markdown, CSV (formül enjeksiyonu korumalı), JSON

## Komut satırı

```text
CryptonPrivEscCheck.exe --scan [--report <yol>]... [--baseline <dosya>] [--save-baseline <dosya>]
                        [--allowlist <dosya>] [--no-allowlist]
```

Çıkış kodu: `0` yüksek bulgu yok · `2` yüksek bulgu var · `1` hata.

## Güvenlik ve sınırlar

- Tarama salt okunurdur; istismar veya yük çalıştırma kodu yoktur; telemetri yok
- Kimlik Bilgisi Yöneticisi denetimi kayıtlı parolaları okuyup arayüzde ve raporlarda **düz metin** gösterebilir: raporları gizli tutun
- Arayüzden Kimlik Bilgisi Yöneticisi kayıtları (onayla) silinebilir; bu işlem sistemi değiştirir
- Veri klasörü: `%LOCALAPPDATA%\CryptonPrivEscCheck` (izin listesi, referans)

## Hızlı başlangıç

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
# → dist\CryptonPrivEscCheck.exe
```

Derleme için .NET 10 SDK gerekir. Ayrıntılı kullanım: [docs/KULLANIM.md](docs/KULLANIM.md)

## Yetkili kullanım

Yalnızca size ait veya yazılı yetkiniz olan sistemlerde kullanın. Araç savunma, denetim ve farkındalık amaçlıdır; kötüye kullanım sorumluluğu kullanıcıya aittir.

---

<sub>.NET 10 · WPF · Türkçe arayüz · Crypton araç ailesinin bir parçasıdır.</sub>
