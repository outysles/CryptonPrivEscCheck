using System.Collections.Concurrent;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;

namespace Crypton.PrivEscCheck.Core;

/// <summary>Dosya, klasör ve kayıt defteri ACL'lerini salt okunur biçimde okuyup düşük yetkili bağlama göre değerlendirir.</summary>
public sealed class Probe
{
    private readonly ConcurrentDictionary<string, AclVerdict?> _cache = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, string> _names = new();
    public HashSet<string> Principals { get; }
    public int AccessDenied;

    public Probe(HashSet<string> principals) => Principals = principals;

    public static Probe ForCurrentUser()
    {
        var sids = new List<string>();
        try
        {
            using var id = WindowsIdentity.GetCurrent();
            if (id.User != null) sids.Add(id.User.Value);
            if (id.Groups != null) sids.AddRange(id.Groups.Select(g => g.Value));
        }
        catch { }
        return new Probe(AclClassifier.LowPrivPrincipals(sids));
    }

    public string NameOf(string? sid)
    {
        if (sid == null) return "-";
        return _names.GetOrAdd(sid, s =>
        {
            try { return new SecurityIdentifier(s).Translate(typeof(NTAccount)).Value; }
            catch { return s; }
        });
    }

    public string Describe(AclVerdict v, bool service = false) => $"{NameOf(v.Sid)}: {AclClassifier.RightsText(v.Rights, service)}";

    /// <summary>Dosya içeriği yönetici olmayan biri tarafından değiştirilebilir mi? Dosya yoksa/okunamazsa null.</summary>
    public AclVerdict? File(string path) => _cache.GetOrAdd("F|" + path, _ =>
    {
        try
        {
            if (!System.IO.File.Exists(path)) return null;
            var sec = new FileInfo(path).GetAccessControl(AccessControlSections.Access);
            return AclClassifier.Evaluate(Rules(sec), Principals, AclClassifier.FileModify);
        }
        catch (UnauthorizedAccessException) { Interlocked.Increment(ref AccessDenied); return null; }
        catch { return null; }
    });

    /// <summary>Klasöre dosya (veya <paramref name="subdir"/> ise alt klasör) oluşturulabilir mi?</summary>
    public AclVerdict? Dir(string path, bool subdir = false) => _cache.GetOrAdd((subdir ? "S|" : "D|") + path, _ =>
    {
        try
        {
            if (!Directory.Exists(path)) return null;
            var sec = new DirectoryInfo(path).GetAccessControl(AccessControlSections.Access);
            return AclClassifier.Evaluate(Rules(sec), Principals, subdir ? AclClassifier.DirCreateSubdir : AclClassifier.DirCreateFile);
        }
        catch (UnauthorizedAccessException) { Interlocked.Increment(ref AccessDenied); return null; }
        catch { return null; }
    });

    public bool CanCreateFileIn(string dir) => Dir(dir)?.Writable == true;

    /// <summary>Var olmayan bir klasör için: oluşturulabilir mi (en yakın var olan üst klasörde alt klasör oluşturma hakkı)?</summary>
    public (bool Creatable, string? Ancestor, AclVerdict? Verdict) MissingDirCreatable(string path)
    {
        try
        {
            var cur = Path.GetDirectoryName(Path.GetFullPath(path).TrimEnd('\\'));
            for (var depth = 0; cur != null && depth < 32; depth++)
            {
                if (Directory.Exists(cur))
                {
                    var v = Dir(cur, subdir: true);
                    return (v?.Writable == true, cur, v);
                }
                cur = Path.GetDirectoryName(cur);
            }
        }
        catch { }
        return (false, null, null);
    }

    public AclVerdict? Key(RegistryKey root, string sub)
    {
        return _cache.GetOrAdd("K|" + root.Name + "\\" + sub, _ =>
        {
            try
            {
                using var k = root.OpenSubKey(sub, RegistryKeyPermissionCheck.ReadSubTree, RegistryRights.ReadPermissions);
                if (k == null) return null;
                var sec = k.GetAccessControl(AccessControlSections.Access);
                return AclClassifier.Evaluate(Rules(sec), Principals, AclClassifier.RegistryWrite);
            }
            catch (System.Security.SecurityException) { Interlocked.Increment(ref AccessDenied); return null; }
            catch (UnauthorizedAccessException) { Interlocked.Increment(ref AccessDenied); return null; }
            catch { return null; }
        });
    }

    private static IEnumerable<Ace> Rules(CommonObjectSecurity sec)
    {
        foreach (AccessRule r in sec.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            var mask = r switch
            {
                FileSystemAccessRule f => (int)f.FileSystemRights,
                RegistryAccessRule g => (int)g.RegistryRights,
                _ => 0,
            };
            yield return new Ace(((SecurityIdentifier)r.IdentityReference).Value, r.AccessControlType == AccessControlType.Allow, mask,
                (r.PropagationFlags & PropagationFlags.InheritOnly) != 0);
        }
    }
}
