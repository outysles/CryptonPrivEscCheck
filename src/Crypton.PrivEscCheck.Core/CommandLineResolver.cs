namespace Crypton.PrivEscCheck.Core;

public sealed record ResolvedCommand(string? Path, string Arguments, string? Wrapper);

/// <summary>
/// Komut satırını hedef dosya yoluna çözer: tırnaklar, ortam değişkenleri, sürücü yolu önekleri ve
/// rundll32/regsvr32/cmd/powershell/wscript/cscript/mshta sarmalayıcıları (hedef gösterilir).
/// </summary>
public sealed class CommandLineResolver
{
    private readonly Func<string, bool> _exists;
    private readonly Func<string, string> _expand;
    private readonly string _windir;
    private readonly string[] _searchDirs;

    public CommandLineResolver(Func<string, bool> exists, string windir, IEnumerable<string>? searchDirs = null, Func<string, string>? expand = null)
    {
        _exists = exists;
        _windir = windir.TrimEnd('\\');
        _expand = expand ?? Environment.ExpandEnvironmentVariables;
        _searchDirs = (searchDirs ?? new[] { _windir + @"\System32", _windir, _windir + @"\System32\wbem", _windir + @"\System32\WindowsPowerShell\v1.0" }).ToArray();
    }

    public static CommandLineResolver CreateDefault()
    {
        var windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var dirs = new List<string> { windir + @"\System32", windir, windir + @"\System32\wbem", windir + @"\System32\WindowsPowerShell\v1.0" };
        foreach (var p in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            if (!dirs.Contains(p, StringComparer.OrdinalIgnoreCase)) dirs.Add(p);
        return new CommandLineResolver(SafeExists, windir, dirs);
    }

    private static bool SafeExists(string p)
    {
        try { return p.IndexOfAny(Path.GetInvalidPathChars()) < 0 && File.Exists(p); } catch { return false; }
    }

    private static readonly string[] ExecutableExt = { ".exe", ".dll", ".sys", ".bat", ".cmd", ".com", ".scr", ".ps1", ".vbs", ".js", ".hta", ".cpl", ".ocx" };

    private static readonly string[] Wrappers = { "rundll32", "regsvr32", "cmd", "powershell", "pwsh", "wscript", "cscript", "mshta" };

    public ResolvedCommand Resolve(string? command, string? defaultExt = null) => Resolve(command, defaultExt, 0);

    private ResolvedCommand Resolve(string? command, string? defaultExt, int depth)
    {
        var s = (command ?? "").Trim().Trim('\0');
        if (s.Length == 0) return new ResolvedCommand(null, "", null);
        s = NormalizePrefix(_expand(s));

        var (exe, rest) = SplitFirst(s);
        if (exe.Length == 0 || exe.StartsWith('/') || exe.StartsWith('-')) return new ResolvedCommand(null, s, null);
        var exePath = Locate(exe, defaultExt);
        var stem = Path.GetFileNameWithoutExtension(exePath).ToLowerInvariant();
        if (depth > 3 || !Wrappers.Contains(stem)) return new ResolvedCommand(exePath, rest, null);

        var wrapper = Path.GetFileName(exePath);
        string? target = null;
        var args = Tokenize(rest);
        switch (stem)
        {
            case "rundll32":
            {
                var first = rest.TrimStart();
                while (first.StartsWith('/') || first.StartsWith('-'))
                {
                    var sp = first.IndexOf(' ');
                    first = sp < 0 ? "" : first[(sp + 1)..].TrimStart();
                }
                string dll;
                if (first.StartsWith('"'))
                {
                    var end = first.IndexOf('"', 1);
                    dll = end > 0 ? first[1..end] : first[1..];
                }
                else
                {
                    var cut = first.IndexOfAny(new[] { ',', ' ' });
                    dll = cut >= 0 ? first[..cut] : first;
                }
                if (dll.Length > 0 && !LooksLikeUrlOrScript(dll)) target = Locate(dll, ".dll");
                break;
            }
            case "regsvr32":
            {
                var file = args.LastOrDefault(a => !a.StartsWith('/') && !a.StartsWith('-'));
                // /i:http://... (Squiblydoo): asıl yük uzak scriptlet'tir; scrobj.dll'i hedef göstermek yanıltıcı olur
                if (file != null && !LooksLikeUrlOrScript(file) && !rest.Contains("://")) target = Locate(file, ".dll");
                break;
            }
            case "cmd":
            {
                var idx = IndexOfSwitch(rest, "/c", "/k", "/r");
                if (idx >= 0)
                {
                    var inner = StripStart(rest[(idx + 2)..].Trim());
                    if (inner.StartsWith('"') && inner.EndsWith('"') && inner.Count(c => c == '"') == 2) inner = inner[1..^1];
                    var r = Resolve(inner, null, depth + 1);
                    if (r.Path != null) return new ResolvedCommand(r.Path, rest, r.Wrapper ?? wrapper);
                }
                break;
            }
            case "powershell":
            case "pwsh":
            {
                for (var i = 0; i < args.Count - 1; i++)
                    if (args[i].Equals("-file", StringComparison.OrdinalIgnoreCase) || args[i].Equals("-f", StringComparison.OrdinalIgnoreCase))
                    {
                        target = Locate(args[i + 1], ".ps1");
                        break;
                    }
                break;
            }
            case "wscript":
            case "cscript":
            {
                var file = args.FirstOrDefault(a => !a.StartsWith("//") && !a.StartsWith('/'));
                if (file != null) target = Locate(file, null);
                break;
            }
            case "mshta":
            {
                var file = args.FirstOrDefault();
                if (file != null && !LooksLikeUrlOrScript(file)) target = Locate(file, ".hta");
                break;
            }
        }
        return target != null ? new ResolvedCommand(target, rest, wrapper) : new ResolvedCommand(exePath, rest, null);
    }

    /// <summary>"start" komutunu, isteğe bağlı pencere başlığını ve anahtarlarını atlar.</summary>
    private static string StripStart(string s)
    {
        if (!s.StartsWith("start ", StringComparison.OrdinalIgnoreCase) && !s.Equals("start", StringComparison.OrdinalIgnoreCase)) return s;
        var r = s[5..].TrimStart();
        if (r.StartsWith("\"\"")) r = r[2..].TrimStart();
        while (r.StartsWith('/'))
        {
            var sp = r.IndexOf(' ');
            r = sp < 0 ? "" : r[(sp + 1)..].TrimStart();
        }
        return r;
    }

    private static int IndexOfSwitch(string s, params string[] switches)
    {
        var tokens = s.Split(' ');
        var pos = 0;
        foreach (var t in tokens)
        {
            if (switches.Any(sw => t.Equals(sw, StringComparison.OrdinalIgnoreCase))) return pos;
            pos += t.Length + 1;
        }
        return -1;
    }

    private static bool LooksLikeUrlOrScript(string s)
    {
        var l = s.ToLowerInvariant();
        return l.Contains("://") || l.StartsWith("javascript:") || l.StartsWith("vbscript:") || l.StartsWith("about:") || l.StartsWith("\\\\");
    }

    private string NormalizePrefix(string s)
    {
        if (s.StartsWith(@"\??\")) s = s[4..];
        if (s.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) s = _windir + s[11..];
        else if (s.StartsWith(@"SystemRoot\", StringComparison.OrdinalIgnoreCase)) s = _windir + "\\" + s[11..];
        else if (s.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase) || s.StartsWith(@"SysWOW64\", StringComparison.OrdinalIgnoreCase)) s = _windir + "\\" + s;
        else if (s.StartsWith(@"autocheck ", StringComparison.OrdinalIgnoreCase)) s = s[10..];
        return s;
    }

    private (string exe, string rest) SplitFirst(string s)
    {
        if (s.StartsWith('"'))
        {
            var end = s.IndexOf('"', 1);
            if (end < 0) return (s[1..], "");
            return (s[1..end], s[(end + 1)..].Trim());
        }
        var parts = s.Split(' ');
        // Tırnaksız ve boşluk içeren yollar: en kısa var olan öneki seç (Windows'un kendi davranışı gibi)
        if (Path.IsPathRooted(parts[0]))
        {
            for (var i = 1; i <= parts.Length; i++)
            {
                var cand = string.Join(' ', parts.Take(i));
                if (_exists(cand) || (!Path.HasExtension(cand) && _exists(cand + ".exe")))
                    return (cand, string.Join(' ', parts.Skip(i)).Trim());
            }
            // Hiçbiri yoksa (silinmiş dosya): çalıştırılabilir uzantıyla biten ilk öneki seç
            for (var i = 1; i <= parts.Length; i++)
            {
                var cand = string.Join(' ', parts.Take(i));
                if (ExecutableExt.Contains(Path.GetExtension(cand).ToLowerInvariant()))
                    return (cand, string.Join(' ', parts.Skip(i)).Trim());
            }
        }
        return (parts[0], string.Join(' ', parts.Skip(1)).Trim());
    }

    public string Locate(string file, string? defaultExt)
    {
        file = file.Trim().Trim('"');
        if (file.Length == 0) return file;
        file = NormalizePrefix(_expand(file));
        var hasExt = Path.HasExtension(file) && Path.GetExtension(file).Length <= 5;
        if (Path.IsPathRooted(file))
        {
            if (_exists(file)) return file;
            foreach (var ext in new[] { defaultExt, ".exe" })
                if (!hasExt && ext != null && _exists(file + ext)) return file + ext;
            return file;
        }
        var candidates = hasExt ? new[] { file } : new[] { file + (defaultExt ?? ".exe"), file + ".exe", file };
        foreach (var dir in _searchDirs)
            foreach (var c in candidates)
            {
                var full = Path.Combine(dir, c);
                if (_exists(full)) return full;
            }
        return hasExt ? file : file + (defaultExt ?? ".exe");
    }

    /// <summary>Tırnaklara duyarlı basit argüman ayırıcı.</summary>
    public static List<string> Tokenize(string s)
    {
        var list = new List<string>();
        var cur = new System.Text.StringBuilder();
        var inQ = false;
        foreach (var c in s)
        {
            if (c == '"') { inQ = !inQ; continue; }
            if (c == ' ' && !inQ)
            {
                if (cur.Length > 0) { list.Add(cur.ToString()); cur.Clear(); }
                continue;
            }
            cur.Append(c);
        }
        if (cur.Length > 0) list.Add(cur.ToString());
        return list;
    }
}
