using System.ComponentModel;
using System.Runtime.InteropServices;

namespace Crypton.PrivEscCheck.Core;

/// <summary>Geçerli oturumun Credential Manager hedefleri (yalnızca ad/tür; içerik okunmaz) ve güvenli silme.</summary>
public static class SavedCredentials
{
    public static IReadOnlyList<SavedCredentialEntry> List()
    {
        try
        {
            return Native.CredentialTargets()
                .Where(c => !string.IsNullOrWhiteSpace(c.Target))
                .Select(c => new SavedCredentialEntry(c.Target, c.Type))
                .ToList();
        }
        catch
        {
            return Array.Empty<SavedCredentialEntry>();
        }
    }

    /// <summary>Bulgu metni ve düzeltme ipucu için özet; parola içeriği yok.</summary>
    public static string BuildEvidence(IReadOnlyList<SavedCredentialEntry> creds)
    {
        if (creds.Count == 0) return "Kayıtlı kimlik bilgisi kalmadı.";
        var domain = creds.Count(c => c.IsDomainPassword);
        return $"{creds.Count} kayıtlı kimlik bilgisi ({domain} etki alanı parolası). Hedefler: " +
               string.Join(", ", creds.Take(10).Select(c => c.Target)) +
               (creds.Count > 10 ? " …" : "") + ". İçerik okunmadı.";
    }

    public static string BuildRemediation(IReadOnlyList<SavedCredentialEntry>? creds = null)
    {
        var example = creds?.FirstOrDefault()?.Target;
        if (string.IsNullOrWhiteSpace(example)) example = "TERMSRV/sunucu-adi";
        return
            "Gereksiz kayıtlı kimlik bilgilerini kaldırın.\n" +
            "Nasıl: Win+R tuşlarına basın → cmd yazıp Enter (veya PowerShell açın).\n" +
            "Listelemek için: cmdkey /list\n" +
            $"Silmek için: cmdkey /delete:{example}\n" +
            "Ayrıca bu paneldeki listeden tek tek veya toplu silebilirsiniz.";
    }

    public static bool TryDelete(string target, int type, out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(target))
        {
            error = "Hedef adı boş.";
            return false;
        }

        if (Native.TryDeleteCredential(target, type, out var code))
            return true;

        error = code switch
        {
            1168 => "Kayıt bulunamadı (zaten silinmiş olabilir).",
            5 => "Erişim reddedildi.",
            87 => "Geçersiz parametre.",
            _ => $"Silinemedi (Win32 {code}): {FriendlyWin32(code)}",
        };
        return false;
    }

    private static string FriendlyWin32(int code)
    {
        try { return new Win32Exception(code).Message; }
        catch { return Marshal.GetExceptionForHR(Marshal.GetHRForLastWin32Error())?.Message ?? code.ToString(); }
    }
}

public sealed record SavedCredentialEntry(string Target, int Type)
{
    public bool IsDomainPassword => Type == 2;

    public string TypeLabel => Type switch
    {
        1 => "Genel",
        2 => "Etki alanı parolası",
        3 => "Etki alanı sertifikası",
        4 => "Görünür etki alanı parolası",
        5 => "Genel sertifika",
        6 => "Etki alanı genişletilmiş",
        _ => $"Tür {Type}",
    };
}
