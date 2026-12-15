using System.ComponentModel;
using System.Runtime.InteropServices;

namespace Crypton.PrivEscCheck.Core;

/// <summary>Geçerli oturumun Credential Manager kayıtları: listeleme, somut kanıt (CredRead) ve silme.</summary>
public static class SavedCredentials
{
    public static IReadOnlyList<SavedCredentialEntry> List(bool readSecrets = true)
    {
        try
        {
            return Native.CredentialTargets()
                .Where(c => !string.IsNullOrWhiteSpace(c.Target))
                .Select(c => readSecrets ? ReadEntry(c.Target, c.Type) : new SavedCredentialEntry(c.Target, c.Type))
                .ToList();
        }
        catch
        {
            return Array.Empty<SavedCredentialEntry>();
        }
    }

    public static SavedCredentialEntry ReadEntry(string target, int type)
    {
        if (Native.TryReadCredential(target, type, out var user, out var secret, out var code))
            return new SavedCredentialEntry(target, type, user, secret, null);

        var err = code switch
        {
            1168 => "kayıt yok",
            5 => "erişim reddedildi",
            87 => "geçersiz parametre",
            _ => $"Win32 {code}",
        };
        return new SavedCredentialEntry(target, type, null, null, err);
    }

    /// <summary>Bulgu kanıtı: hedefler + okunabilen kullanıcı/parola (somut kanıt).</summary>
    public static string BuildEvidence(IReadOnlyList<SavedCredentialEntry> creds)
    {
        if (creds.Count == 0) return "Kayıtlı kimlik bilgisi kalmadı.";
        var domain = creds.Count(c => c.IsDomainPassword);
        var readable = creds.Count(c => c.HasSecret);
        var sb = new System.Text.StringBuilder();
        sb.Append($"{creds.Count} kayıtlı kimlik bilgisi ({domain} etki alanı parolası, {readable} parolası okundu).");
        foreach (var c in creds.Take(10))
        {
            sb.Append("\n• ").Append(c.Target);
            sb.Append(" [").Append(c.TypeLabel).Append(']');
            if (!string.IsNullOrWhiteSpace(c.UserName))
                sb.Append(" | kullanıcı: ").Append(c.UserName);
            if (c.HasSecret)
                sb.Append(" | parola: ").Append(c.Secret);
            else if (!string.IsNullOrWhiteSpace(c.ReadError))
                sb.Append(" | parola okunamadı (").Append(c.ReadError).Append(')');
            else
                sb.Append(" | parola: (yok)");
        }
        if (creds.Count > 10) sb.Append("\n…");
        return sb.ToString();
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

public sealed record SavedCredentialEntry(
    string Target,
    int Type,
    string? UserName = null,
    string? Secret = null,
    string? ReadError = null)
{
    public bool IsDomainPassword => Type == 2;
    public bool HasSecret => !string.IsNullOrEmpty(Secret);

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

    public string SecretDisplay => HasSecret
        ? Secret!
        : !string.IsNullOrWhiteSpace(ReadError) ? $"(okunamadı: {ReadError})" : "(yok)";

    public string UserDisplay => string.IsNullOrWhiteSpace(UserName) ? "—" : UserName;
}
