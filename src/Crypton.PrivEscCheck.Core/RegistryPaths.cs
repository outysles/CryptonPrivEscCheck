using Microsoft.Win32;

namespace Crypton.PrivEscCheck.Core;

/// <summary>Bulgu hedeflerini regedit LastKey (Computer\HKEY_...) biçimine çevirir.</summary>
public static class RegistryPaths
{
    public static bool LooksLikeRegistryTarget(string? target)
    {
        if (string.IsNullOrWhiteSpace(target)) return false;
        var t = target.Trim();
        return t.StartsWith("HKLM", StringComparison.OrdinalIgnoreCase)
               || t.StartsWith("HKCU", StringComparison.OrdinalIgnoreCase)
               || t.StartsWith("HKCR", StringComparison.OrdinalIgnoreCase)
               || t.StartsWith("HKU", StringComparison.OrdinalIgnoreCase)
               || t.StartsWith("HKCC", StringComparison.OrdinalIgnoreCase)
               || t.StartsWith("HKEY_", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Anahtar yoksa (değer adı gibi) bir üst yolu dener.</summary>
    public static bool TryBuildRegeditLastKey(string? target, out string lastKey)
    {
        lastKey = "";
        if (!TryParse(target, out var hive, out var path)) return false;

        if (!string.IsNullOrEmpty(path) && !KeyExists(hive, path))
        {
            var cut = path.LastIndexOf('\\');
            if (cut > 0) path = path[..cut];
        }

        lastKey = string.IsNullOrEmpty(path) ? @"Computer\" + hive : $@"Computer\{hive}\{path}";
        return true;
    }

    private static bool TryParse(string? target, out string hive, out string path)
    {
        hive = "";
        path = "";
        if (string.IsNullOrWhiteSpace(target)) return false;
        var raw = target.Trim();
        if (raw.Contains('+'))
        {
            var first = raw.Split('+', 2)[0].Trim();
            var slash = raw.IndexOf('\\');
            var rest = slash >= 0 ? raw[slash..] : "";
            raw = first + rest;
        }

        if (raw.StartsWith("HKEY_", StringComparison.OrdinalIgnoreCase))
        {
            var slash = raw.IndexOf('\\');
            if (slash < 0) { hive = raw; path = ""; }
            else { hive = raw[..slash]; path = raw[(slash + 1)..]; }
        }
        else if (raw.StartsWith("HKLM", StringComparison.OrdinalIgnoreCase))
        {
            hive = "HKEY_LOCAL_MACHINE";
            path = raw.Length > 4 && raw[4] == '\\' ? raw[5..] : "";
        }
        else if (raw.StartsWith("HKCU", StringComparison.OrdinalIgnoreCase))
        {
            hive = "HKEY_CURRENT_USER";
            path = raw.Length > 4 && raw[4] == '\\' ? raw[5..] : "";
        }
        else if (raw.StartsWith("HKCR", StringComparison.OrdinalIgnoreCase))
        {
            hive = "HKEY_CLASSES_ROOT";
            path = raw.Length > 4 && raw[4] == '\\' ? raw[5..] : "";
        }
        else if (raw.StartsWith("HKCC", StringComparison.OrdinalIgnoreCase))
        {
            hive = "HKEY_CURRENT_CONFIG";
            path = raw.Length > 4 && raw[4] == '\\' ? raw[5..] : "";
        }
        else if (raw.StartsWith("HKU", StringComparison.OrdinalIgnoreCase))
        {
            hive = "HKEY_USERS";
            path = raw.Length > 3 && raw[3] == '\\' ? raw[4..] : "";
        }
        else return false;

        path = path.Trim('\\');
        return true;
    }

    private static bool KeyExists(string hive, string path)
    {
        try
        {
            using var root = OpenHive(hive);
            if (root == null) return false;
            using var k = root.OpenSubKey(path);
            return k != null;
        }
        catch { return false; }
    }

    private static RegistryKey? OpenHive(string hive) => hive.ToUpperInvariant() switch
    {
        "HKEY_LOCAL_MACHINE" => Registry.LocalMachine,
        "HKEY_CURRENT_USER" => Registry.CurrentUser,
        "HKEY_CLASSES_ROOT" => Registry.ClassesRoot,
        "HKEY_USERS" => Registry.Users,
        "HKEY_CURRENT_CONFIG" => Registry.CurrentConfig,
        _ => null,
    };
}
