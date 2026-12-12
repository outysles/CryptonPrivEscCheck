# Crypton PrivEsc Check — Kullanım

Crypton PrivEsc Check, yetkili iç değerlendirmeler için **salt okunur** bir yerel Windows yetki yükseltme (privilege escalation) **yapılandırma hatası** denetleyicisidir. Bulduğu hataları düzeltilsin diye raporlar; **hiçbirini sömürmez**, sistemde dosya/hizmet/kayıt defteri değişikliği yapmaz, yük (payload) çalıştırmaz. Ağ bağlantısı ve telemetri yoktur.

> Yalnızca yetkiniz olan sistemlerde kullanın.

## Başlatma

`CryptonPrivEscCheck.exe` dosyasını çalıştırın (kurulum gerekmez). Uygulama normal kullanıcıyla açılır ve tarama otomatik başlar.

- **Yönetici değilken** kapsam kısıtlıdır: bazı hizmet tanımları, SYSTEM görevleri ve korumalı nesnelerin izinleri okunamaz. Durum çubuğundaki **uyarılar** bağlantısı neyin okunamadığını gösterir.
- **Yönetici olarak yeniden başlat** düğmesi uygulamayı UAC onayıyla tam kapsamda yeniden açar.
- Bulgular "yönetici olmayan bir kullanıcı ne yapabilir?" sorusuna göre değerlendirilir; yönetici olarak çalışırken de Administrators/SYSTEM hakları bulgu sayılmaz.

## Denetimler

| Kategori | Kurallar |
|---|---|
| Hizmet | Yazılabilir ikili dosya, yazılabilir klasör (DLL hijack), tırnaksız yol (yazılabilir ara klasörlü / bilgi), zayıf hizmet DACL'i (SERVICE_CHANGE_CONFIG, WRITE_DAC, WRITE_OWNER), yazılabilir hizmet kayıt anahtarı, yazılabilir ServiceDll, yazılabilir betik |
| Kayıt Defteri | AlwaysInstallElevated (HKLM + HKCU birlikte), yazılabilir HKLM Run/RunOnce, yazılabilir otomatik başlatma hedefi, yazılabilir hassas anahtarlar (Winlogon, IFEO, LSA, Services…) |
| PATH / DLL | Sistem PATH'inde yazılabilir klasör, PATH'te eksik ama oluşturulabilir klasör |
| Zamanlanmış Görev | SYSTEM/yönetici/hizmet hesabıyla çalışan görevlerin yazılabilir programı, klasörü veya betiği |
| Belirteç Ayrıcalığı | SeImpersonate, SeAssignPrimaryToken, SeBackup, SeRestore, SeTakeOwnership, SeDebug, SeLoadDriver, SeTcb, SeCreateToken, SeManageVolume |
| Kimlik Bilgisi | unattend.xml/sysprep parolaları, GPP cpassword (Groups.xml vb.), Winlogon DefaultPassword, Credential Manager kayıtları, RDP geçmişi — **parola değerleri asla gösterilmez veya çözülmez** |
| Sıkılaştırma | UAC (EnableLUA, ConsentPromptBehaviorAdmin, LocalAccountTokenFilterPolicy), LSASS RunAsPPL, WDigest, Credential Guard, LAPS, SMB imzalama |
| Başlangıç Klasörü | Tüm kullanıcılar Başlangıç klasörünün yazılabilir olması |

Her bulgu için seviye (Yüksek/Orta/Düşük/Bilgi), kanıt (hangi hesap hangi hakka sahip), gerekçe, düzeltme ve MITRE ATT&CK tekniği gösterilir. İkili dosyalar için Authenticode imzası denetlenir (ağa çıkılmaz).

**Seviye mantığı:** yazılabilir hedef SYSTEM/yönetici bağlamında çalışıyorsa Yüksek, LocalService/NetworkService ise Orta, diğer hesaplarda Düşük; klasör/DLL gibi dolaylı yollar bir kademe düşük puanlanır. Yükseltilmiş yönetici belirtecindeki ayrıcalıklar beklendiği için Bilgi seviyesindedir.

## Arayüz

- **Ara**, kategori ve en düşük seviye filtreleri; sütun başlıklarıyla sıralama.
- Sağ panel: kanıt, gerekçe, düzeltme, imza. Sağ tık: konumu aç, kopyala, izin listesine ekle.
- **İzin listesi**: kabul edilmiş riskleri gizler (kural kimliği ve/veya hedef öneki). Kural ve hedef birlikte boş olamaz.
- **Referans al**: mevcut bulguları kaydeder; "Yalnızca yeni bulgular" ile sonraki taramalarda yalnızca yeni çıkanlar gösterilir.
- **Rapor dışa aktar**: görünen bulgular HTML, Markdown, CSV (formül enjeksiyonuna karşı korumalı) veya JSON.

## Komut satırı

```
CryptonPrivEscCheck.exe --scan [--report rapor.html] [--report rapor.csv] [--baseline ref.json] [--save-baseline ref.json] [--allowlist dosya.json] [--no-allowlist]
```

Çıkış kodu: `0` yüksek seviyeli bulgu yok, `2` yüksek seviyeli bulgu var, `1` hata. Konsoldan çıktı görmek için `cmd` içinde `start /wait` ile veya PowerShell'de `Start-Process -Wait` ile çalıştırabilirsiniz.

## Veri klasörü

`%LOCALAPPDATA%\CryptonPrivEscCheck` (`allowlist.json`, `baseline.json`). `CRYPTON_PE_DATA_DIR` ortam değişkeniyle değiştirilebilir. Uygulama başka hiçbir yere yazmaz (raporlar hariç, seçtiğiniz yola).

## Sınırlamalar

- Yalnızca tespit yapar; bulguları doğrulamak ve düzeltmek değerlendiricinin işidir.
- Yönetici olmadan kapsam azalır; bazı denetimler (ör. tüm görevler, bazı hizmet DACL'leri) yönetici yetkisi gerektirir.
- ACL değerlendirmesi sezgiseldir (koşullu ACE'ler, bütünlük düzeyleri, AppLocker/WDAC gibi engeller hesaba katılmaz); yanlış pozitif veya negatif olabilir.
- DLL hijack denetimi yazılabilir klasörleri raporlar; eksik DLL'leri (phantom DLL) süreç izleme ile aramaz.
