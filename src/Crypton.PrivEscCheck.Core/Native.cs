using System.Runtime.InteropServices;
using System.Security.AccessControl;

namespace Crypton.PrivEscCheck.Core;

/// <summary>Win32 sorguları: hizmet DACL'i, belirteç ayrıcalıkları, Credential Manager hedefleri/silme, etki alanı üyeliği.</summary>
internal static class Native
{
    private const uint SC_MANAGER_CONNECT = 0x1, READ_CONTROL = 0x20000, DACL_SECURITY_INFORMATION = 0x4, TOKEN_QUERY = 0x8;

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenSCManager(string? machine, string? db, uint access);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenService(IntPtr scm, string name, uint access);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool QueryServiceObjectSecurity(IntPtr svc, uint info, byte[]? sd, uint size, out uint needed);

    [DllImport("advapi32.dll")]
    private static extern bool CloseServiceHandle(IntPtr h);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr h);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr token, int cls, IntPtr info, int len, out int needed);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool LookupPrivilegeName(string? system, ref long luid, System.Text.StringBuilder? name, ref int len);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CredEnumerate(string? filter, int flags, out int count, out IntPtr creds);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CredDelete(string targetName, int type, int flags);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CredRead(string targetName, int type, int flags, out IntPtr credential);

    [DllImport("advapi32.dll")]
    private static extern void CredFree(IntPtr p);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CREDENTIAL
    {
        public int Flags;
        public int Type;
        public IntPtr TargetName;
        public IntPtr Comment;
        public long LastWritten;
        public int CredentialBlobSize;
        public IntPtr CredentialBlob;
        public int Persist;
        public int AttributeCount;
        public IntPtr Attributes;
        public IntPtr TargetAlias;
        public IntPtr UserName;
    }

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetGetJoinInformation(string? server, out IntPtr name, out int status);

    [DllImport("netapi32.dll")]
    private static extern int NetApiBufferFree(IntPtr p);

    /// <summary>Hizmetin DACL girdileri; okunamazsa null (ör. erişim reddedildi).</summary>
    public static List<Ace>? ServiceDacl(string service)
    {
        var scm = OpenSCManager(null, null, SC_MANAGER_CONNECT);
        if (scm == IntPtr.Zero) return null;
        try
        {
            var svc = OpenService(scm, service, READ_CONTROL);
            if (svc == IntPtr.Zero) return null;
            try
            {
                QueryServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, null, 0, out var needed);
                if (needed == 0 || needed > 65536) return null;
                var buf = new byte[needed];
                if (!QueryServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, buf, needed, out _)) return null;
                var sd = new RawSecurityDescriptor(buf, 0);
                return FromRaw(sd.DiscretionaryAcl);
            }
            finally { CloseServiceHandle(svc); }
        }
        finally { CloseServiceHandle(scm); }
    }

    public static List<Ace> FromRaw(RawAcl? acl)
    {
        var list = new List<Ace>();
        if (acl == null) return list;
        foreach (var a in acl)
        {
            if (a is not CommonAce ca) continue;
            if (ca.AceQualifier is not (AceQualifier.AccessAllowed or AceQualifier.AccessDenied)) continue;
            list.Add(new Ace(ca.SecurityIdentifier.Value, ca.AceQualifier == AceQualifier.AccessAllowed, ca.AccessMask,
                (ca.AceFlags & AceFlags.InheritOnly) != 0));
        }
        return list;
    }

    /// <summary>Geçerli sürecin belirtecindeki ayrıcalıklar: (ad, etkin mi).</summary>
    public static List<(string Name, bool Enabled)> TokenPrivileges()
    {
        var result = new List<(string, bool)>();
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, out var token)) return result;
        try
        {
            GetTokenInformation(token, 3, IntPtr.Zero, 0, out var needed);
            if (needed <= 0 || needed > 65536) return result;
            var buf = Marshal.AllocHGlobal(needed);
            try
            {
                if (!GetTokenInformation(token, 3, buf, needed, out _)) return result;
                var count = Marshal.ReadInt32(buf);
                for (var i = 0; i < count; i++)
                {
                    var off = 4 + i * 12;
                    var luid = Marshal.ReadInt64(buf, off);
                    var attr = Marshal.ReadInt32(buf, off + 8);
                    var len = 0;
                    LookupPrivilegeName(null, ref luid, null, ref len);
                    var sb = new System.Text.StringBuilder(len + 1);
                    if (LookupPrivilegeName(null, ref luid, sb, ref len)) result.Add((sb.ToString(), (attr & 0x2) != 0));
                }
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
        finally { CloseHandle(token); }
        return result;
    }

    /// <summary>Credential Manager'daki hedef adları ve türleri (geçerli oturum).</summary>
    public static List<(string Target, int Type)> CredentialTargets()
    {
        var result = new List<(string, int)>();
        if (!CredEnumerate(null, 0, out var count, out var arr)) return result;
        try
        {
            for (var i = 0; i < count && i < 500; i++)
            {
                var p = Marshal.ReadIntPtr(arr, i * IntPtr.Size);
                var type = Marshal.ReadInt32(p, 4);
                var target = Marshal.PtrToStringUni(Marshal.ReadIntPtr(p, 8)) ?? "";
                result.Add((target, type));
            }
        }
        finally { CredFree(arr); }
        return result;
    }

    /// <summary>Geçerli kullanıcının kaydını CredRead ile okur (somut kanıt: kullanıcı adı + blob/parola).</summary>
    public static bool TryReadCredential(string target, int type, out string? userName, out string? secret, out int win32Error)
    {
        userName = null;
        secret = null;
        win32Error = 0;
        if (string.IsNullOrWhiteSpace(target)) { win32Error = 87; return false; }
        if (!CredRead(target.Trim(), type, 0, out var ptr))
        {
            win32Error = Marshal.GetLastWin32Error();
            return false;
        }
        try
        {
            var cred = Marshal.PtrToStructure<CREDENTIAL>(ptr);
            userName = Marshal.PtrToStringUni(cred.UserName);
            secret = DecodeCredentialBlob(cred.CredentialBlob, cred.CredentialBlobSize, type);
            return true;
        }
        finally { CredFree(ptr); }
    }

    private static string? DecodeCredentialBlob(IntPtr blob, int size, int type)
    {
        if (blob == IntPtr.Zero || size <= 0) return null;
        // Sertifika türleri: parola değil
        if (type is 3 or 5) return $"(sertifika / ikili, {size} bayt)";
        if (size >= 2 && (size % 2) == 0)
        {
            var s = Marshal.PtrToStringUni(blob, size / 2);
            if (!string.IsNullOrEmpty(s)) return s.TrimEnd('\0');
        }
        var ansi = Marshal.PtrToStringAnsi(blob, size);
        return string.IsNullOrEmpty(ansi) ? $"(ikili blob, {size} bayt)" : ansi.TrimEnd('\0');
    }

    /// <summary>Geçerli kullanıcının Credential Manager kaydını siler (CredDelete).</summary>
    public static bool TryDeleteCredential(string target, int type, out int win32Error)
    {
        win32Error = 0;
        if (string.IsNullOrWhiteSpace(target)) { win32Error = 87; return false; }
        if (CredDelete(target.Trim(), type, 0)) return true;
        win32Error = Marshal.GetLastWin32Error();
        return false;
    }

    /// <summary>Makine bir Active Directory etki alanına üye mi?</summary>
    public static bool IsDomainJoined()
    {
        try
        {
            if (NetGetJoinInformation(null, out var name, out var status) != 0) return false;
            NetApiBufferFree(name);
            return status == 3;
        }
        catch { return false; }
    }
}
