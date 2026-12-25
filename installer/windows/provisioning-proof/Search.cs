// Finds a synthetic marker wherever Windows may have written it: files (also inside MSI, MST and other compound files),
// the registry, event logs and process arguments. C# 5, .NET Framework 4 (P4.4a).
//
// A marker never leaves this class except on purpose: callers name a case, and a hit names the case, never the marker.
using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;

namespace OwnRMMProof
{
    public sealed class Hit
    {
        public string Case;
        public string Kind;   // file, registry, event, arguments
        public string Where;  // a path, a key, a log and event number, or a program name
        public bool UserReadable;
        public bool InUse;    // a program held the file so that nobody else could open it
    }

    public static class Markers
    {
        static string Run = "ZQ" + Hex(5);
        static readonly Dictionary<string, string> ByCase = new Dictionary<string, string>();
        static readonly Dictionary<string, string> ByMarker = new Dictionary<string, string>();

        static string Hex(int bytes)
        {
            byte[] b = new byte[bytes];
            using (RandomNumberGenerator r = RandomNumberGenerator.Create()) { r.GetBytes(b); }
            return BitConverter.ToString(b).Replace("-", "");
        }

        internal static string Prefix { get { return Run; } }

        internal static string For(string name)
        {
            string m;
            if (!ByCase.TryGetValue(name, out m))
            {
                m = Run + "C" + ByCase.Count.ToString("D2") + "N" + Hex(8);
                ByCase[name] = m;
                ByMarker[m] = name;
            }
            return m;
        }

        // A run that goes over restarts of the machine, and over two machines, brings its markers along. This comes before
        // anything else uses them.
        public static void Adopt(string name, string marker)
        {
            if (!Regex.IsMatch(marker, "\\AZQ[0-9A-F]{10}C[0-9]{2}N[0-9A-F]{16}\\z") || (ByCase.Count > 0 && marker.Substring(0, 12) != Run)) { throw new ArgumentException("That is no marker of this run."); }
            Run = marker.Substring(0, 12);
            ByCase[name] = marker;
            ByMarker[marker] = name;
        }

        internal const int Length = 32;

        internal static string CaseOf(string candidate)
        {
            string name;
            return ByMarker.TryGetValue(candidate.ToUpperInvariant(), out name) ? name : null;
        }

        // Puts the marker of a case where a control wants it.
        internal static string Fill(string name, string template) { return template.Replace("{marker}", For(name)); }
    }

    // Looks for the marker's fixed start in one pass, in every encoding, then reads the rest.
    public unsafe sealed class Matcher
    {
        readonly List<byte[]> patterns = new List<byte[]>();
        readonly List<int> kinds = new List<int>(); // 0 one byte a character, 1 UTF-16, 2 and 3 Base64, 4 and 5 Base64 written in UTF-16
        readonly bool[] first = new bool[256];

        public Matcher()
        {
            string p = Markers.Prefix;
            foreach (string s in new string[] { p, p.ToLowerInvariant() })
            {
                Add(Encoding.ASCII.GetBytes(s), 0);
                Add(Encoding.Unicode.GetBytes(s), 1);
            }
            foreach (int kind in new int[] { 2, 3 })
            {
                byte[] raw = kind == 2 ? Encoding.ASCII.GetBytes(p) : Encoding.Unicode.GetBytes(p);
                for (int shift = 0; shift < 3; shift++)
                {
                    byte[] padded = new byte[shift + raw.Length];
                    raw.CopyTo(padded, shift);
                    string b64 = Convert.ToBase64String(padded).TrimEnd('=');
                    // The first and last characters also depend on the neighbouring bytes.
                    int skip = shift == 0 ? 0 : shift + 1;
                    string core = b64.Substring(skip, b64.Length - skip - 2);
                    Add(Encoding.ASCII.GetBytes(core), kind);
                    Add(Encoding.Unicode.GetBytes(core), kind + 2);
                }
            }
        }

        void Add(byte[] p, int kind) { patterns.Add(p); kinds.Add(kind); first[p[0]] = true; }

        // The longest match and what follows it: the overlap a reader keeps between two pieces of a file.
        public const int Overlap = 1024;

        public void Find(byte[] buffer, int length, HashSet<string> cases)
        {
            fixed (byte* b = buffer)
            fixed (bool* f = first)
            {
                for (int i = 0; i < length; i++)
                {
                    if (!f[b[i]]) { continue; }
                    for (int k = 0; k < patterns.Count; k++)
                    {
                        byte[] p = patterns[k];
                        if (b[i] != p[0] || i + p.Length > length || b[i + 1] != p[1]) { continue; }
                        int n = 2;
                        while (n < p.Length && b[i + n] == p[n]) { n++; }
                        if (n == p.Length) { Confirm(buffer, length, i, kinds[k], cases); }
                    }
                }
            }
        }

        static void Confirm(byte[] buffer, int length, int at, int kind, HashSet<string> cases)
        {
            string text = null;
            if (kind == 0) { text = Encoding.ASCII.GetString(buffer, at, Math.Min(Markers.Length, length - at)); }
            else if (kind == 1) { text = Encoding.Unicode.GetString(buffer, at, Math.Min(2 * Markers.Length, length - at)); }
            if (text != null)
            {
                string name = Markers.CaseOf(text);
                if (name != null) { cases.Add(name); }
                return;
            }
            bool wide = kind >= 4;
            int step = wide ? 2 : 1;
            int start = at, end = at;
            while (start - step >= 0 && at - start < 400 && IsBase64(buffer[start - step])) { start -= step; }
            while (end < length && end - at < 400 && IsBase64(buffer[end])) { end += step; }
            StringBuilder s = new StringBuilder();
            for (int i = start; i < end; i += step) { s.Append((char)buffer[i]); }
            Regex marker = new Regex(Markers.Prefix + "C[0-9]{2}N[0-9A-F]{16}", RegexOptions.IgnoreCase);
            for (int skip = 0; skip < 4 && skip < s.Length; skip++)
            {
                string piece = s.ToString(skip, (s.Length - skip) / 4 * 4);
                byte[] raw;
                try { raw = Convert.FromBase64String(piece); } catch (FormatException) { continue; }
                foreach (Match m in marker.Matches(Encoding.ASCII.GetString(raw).Replace("\0", "")))
                {
                    string name = Markers.CaseOf(m.Value);
                    if (name != null) { cases.Add(name); }
                }
            }
        }

        static bool IsBase64(byte c)
        {
            return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '-' || c == '_';
        }

        public HashSet<string> InText(string text)
        {
            HashSet<string> cases = new HashSet<string>();
            byte[] b = Encoding.Unicode.GetBytes(text);
            Find(b, b.Length, cases);
            return cases;
        }
    }

    static class Native
    {
        internal const uint GENERIC_READ = 0x80000000, SHARE_ALL = 7, OPEN_EXISTING = 3, BACKUP = 0x02000000, SEQUENTIAL = 0x08000000;
        internal static readonly IntPtr Invalid = new IntPtr(-1);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool ReadFile(IntPtr h, byte[] buffer, int count, out int read, IntPtr overlapped);
        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool GetFileSizeEx(IntPtr h, out long size);
        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool SetFilePointerEx(IntPtr h, long distance, IntPtr moved, uint method);
        [DllImport("kernel32.dll")]
        internal static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern int GetFinalPathNameByHandleW(IntPtr h, StringBuilder path, int size, uint flags);
        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool DeviceIoControl(IntPtr h, uint code, byte[] input, int inputSize, byte[] output, int outputSize, out int returned, IntPtr overlapped);
        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern IntPtr OpenFileById(IntPtr volume, byte[] id, uint access, uint share, IntPtr sa, uint flags);

        // The times are pairs of 32-bit numbers in Windows' own structure, so nothing is padded.
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode, Pack = 4)]
        internal struct FindData
        {
            internal uint Attributes; internal long Created, Accessed, Written; internal uint SizeHigh, SizeLow, Reserved0, Reserved1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] internal string Name;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] internal string Short;
        }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern IntPtr FindFirstFileExW(string pattern, int info, out FindData data, int op, IntPtr filter, int flags);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern bool FindNextFileW(IntPtr h, out FindData data);
        [DllImport("kernel32.dll")]
        internal static extern bool FindClose(IntPtr h);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        internal static extern int RegOpenKeyExW(IntPtr key, string sub, int options, int access, out IntPtr result);
        [DllImport("advapi32.dll")]
        internal static extern int RegCloseKey(IntPtr key);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        internal static extern int RegEnumKeyExW(IntPtr key, int index, StringBuilder name, ref int size, IntPtr reserved, IntPtr cls, IntPtr clsSize, IntPtr time);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        internal static extern int RegEnumValueW(IntPtr key, int index, StringBuilder name, ref int size, IntPtr reserved, IntPtr type, byte[] data, ref int dataSize);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        internal static extern int RegQueryInfoKeyW(IntPtr key, IntPtr cls, IntPtr clsSize, IntPtr reserved, out int subKeys, IntPtr maxSub, IntPtr maxClass, IntPtr values, out int maxName, out int maxData, IntPtr sd, out long time);

        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool LookupPrivilegeValueW(string system, string name, out long luid);
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, byte[] state, int size, IntPtr previous, IntPtr returned);
        [DllImport("kernel32.dll")]
        static extern IntPtr GetCurrentProcess();

        internal static void Enable(string privilege)
        {
            IntPtr token; long luid;
            if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token)) { throw new System.ComponentModel.Win32Exception(); }
            if (!LookupPrivilegeValueW(null, privilege, out luid)) { throw new System.ComponentModel.Win32Exception(); }
            byte[] state = new byte[16];
            BitConverter.GetBytes(1).CopyTo(state, 0);
            BitConverter.GetBytes(luid).CopyTo(state, 4);
            BitConverter.GetBytes(2).CopyTo(state, 12);
            bool ok = AdjustTokenPrivileges(token, false, state, 0, IntPtr.Zero, IntPtr.Zero);
            int error = Marshal.GetLastWin32Error();
            CloseHandle(token);
            if (!ok || error != 0) { throw new System.ComponentModel.Win32Exception(error); }
        }

        [DllImport("ole32.dll")]
        internal static extern int CreateILockBytesOnHGlobal(IntPtr global, bool deleteOnRelease, out IntPtr bytes);
        [DllImport("ole32.dll", CharSet = CharSet.Unicode)]
        internal static extern int StgOpenStorageOnILockBytes(IntPtr bytes, IntPtr priority, uint mode, IntPtr exclude, uint reserved, out IStorage storage);
        [DllImport("kernel32.dll")]
        internal static extern IntPtr GlobalAlloc(uint flags, UIntPtr size);
        [DllImport("kernel32.dll")]
        internal static extern IntPtr GlobalLock(IntPtr h);
        [DllImport("kernel32.dll")]
        internal static extern bool GlobalUnlock(IntPtr h);
    }

    [ComImport, Guid("0000000B-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IStorage
    {
        void CreateStream([MarshalAs(UnmanagedType.LPWStr)] string name, uint mode, uint r1, uint r2, out System.Runtime.InteropServices.ComTypes.IStream stream);
        void OpenStream([MarshalAs(UnmanagedType.LPWStr)] string name, IntPtr r1, uint mode, uint r2, out System.Runtime.InteropServices.ComTypes.IStream stream);
        void CreateStorage([MarshalAs(UnmanagedType.LPWStr)] string name, uint mode, uint r1, uint r2, out IStorage storage);
        void OpenStorage([MarshalAs(UnmanagedType.LPWStr)] string name, IntPtr priority, uint mode, IntPtr exclude, uint reserved, out IStorage storage);
        void CopyTo(uint count, IntPtr iids, IntPtr exclude, IStorage destination);
        void MoveElementTo([MarshalAs(UnmanagedType.LPWStr)] string name, IStorage destination, [MarshalAs(UnmanagedType.LPWStr)] string newName, uint flags);
        void Commit(uint flags);
        void Revert();
        void EnumElements(uint r1, IntPtr r2, uint r3, out IEnumSTATSTG elements);
    }

    [ComImport, Guid("0000000D-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IEnumSTATSTG
    {
        [PreserveSig] int Next(uint count, out System.Runtime.InteropServices.ComTypes.STATSTG element, out uint fetched);
    }

    public static class Search
    {
        static readonly Matcher Match = new Matcher();
        static readonly byte[] Compound = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
        // One pair for each thread that reads.
        const int Piece = (4 << 20) - 4096;
        [ThreadStatic] static byte[] buffer, whole;

        public static long Gone, VolumeFiles, FilesRead, BytesRead, ValuesRead, EventsRead, LogsRead;
        public static readonly List<string> Unread = new List<string>();

        public static void Prepare() { Native.Enable("SeBackupPrivilege"); }

        // Where the time of a run goes.
        public static readonly Dictionary<string, double> Seconds = new Dictionary<string, double>();
        static void Spent(string what, System.Diagnostics.Stopwatch w)
        {
            double had;
            Seconds.TryGetValue(what, out had);
            Seconds[what] = had + w.Elapsed.TotalSeconds;
        }

        // ---- Files ----

        // Returns null when the file could not be opened or read to its end.
        static HashSet<string> InFile(string path)
        {
            IntPtr h = Native.CreateFileW(Long(path), Native.GENERIC_READ, Native.SHARE_ALL, IntPtr.Zero, Native.OPEN_EXISTING, Native.BACKUP | Native.SEQUENTIAL, IntPtr.Zero);
            if (h == Native.Invalid) { return null; }
            if (whole == null) { whole = new byte[Piece]; buffer = new byte[4 << 20]; }
            try
            {
                HashSet<string> cases = new HashSet<string>();
                int kept = 0, read;
                bool start = true, compound = false;
                while (true)
                {
                    if (!Native.ReadFile(h, whole, Piece, out read, IntPtr.Zero)) { return null; }
                    if (read == 0) { break; }
                    Array.Copy(whole, 0, buffer, kept, read);
                    int have = kept + read;
                    if (start && have >= 8) { compound = true; for (int i = 0; i < 8; i++) { compound &= buffer[i] == Compound[i]; } }
                    start = false;
                    Match.Find(buffer, have, cases);
                    System.Threading.Interlocked.Add(ref BytesRead, read);
                    kept = Math.Min(Matcher.Overlap, have);
                    Array.Copy(buffer, have - kept, buffer, 0, kept);
                }
                System.Threading.Interlocked.Increment(ref FilesRead);
                long size;
                // A compound file keeps a stream in pieces that need not follow each other, so read each stream too.
                if (compound && Native.GetFileSizeEx(h, out size) && size < 256L << 20)
                {
                    Native.SetFilePointerEx(h, 0, IntPtr.Zero, 0);
                    byte[] all = new byte[size];
                    int at = 0;
                    byte[] part = new byte[1 << 20];
                    while (at < size && Native.ReadFile(h, part, (int)Math.Min(part.Length, size - at), out read, IntPtr.Zero) && read > 0) { Array.Copy(part, 0, all, at, read); at += read; }
                    InCompound(all, cases);
                }
                return cases;
            }
            finally { Native.CloseHandle(h); }
        }

        static void InCompound(byte[] all, HashSet<string> cases)
        {
            IntPtr global = Native.GlobalAlloc(2, (UIntPtr)(uint)all.Length);
            Marshal.Copy(all, 0, Native.GlobalLock(global), all.Length);
            Native.GlobalUnlock(global);
            IntPtr bytes;
            if (Native.CreateILockBytesOnHGlobal(global, true, out bytes) != 0) { return; }
            try
            {
                IStorage root;
                if (Native.StgOpenStorageOnILockBytes(bytes, IntPtr.Zero, 0x10, IntPtr.Zero, 0, out root) != 0) { return; }
                try { InStorage(root, cases); } finally { Marshal.ReleaseComObject(root); }
            }
            finally { Marshal.Release(bytes); }
        }

        static void InStorage(IStorage storage, HashSet<string> cases)
        {
            IEnumSTATSTG list;
            storage.EnumElements(0, IntPtr.Zero, 0, out list);
            System.Runtime.InteropServices.ComTypes.STATSTG e;
            uint got;
            while (list.Next(1, out e, out got) == 0 && got == 1)
            {
                try
                {
                    if (e.type == 1)
                    {
                        IStorage inner;
                        storage.OpenStorage(e.pwcsName, IntPtr.Zero, 0x10, IntPtr.Zero, 0, out inner);
                        InStorage(inner, cases);
                        Marshal.ReleaseComObject(inner);
                    }
                    else if (e.type == 2)
                    {
                        System.Runtime.InteropServices.ComTypes.IStream s;
                        storage.OpenStream(e.pwcsName, IntPtr.Zero, 0x10, 0, out s);
                        byte[] data = new byte[e.cbSize];
                        IntPtr n = Marshal.AllocHGlobal(4);
                        s.Read(data, data.Length, n);
                        Marshal.FreeHGlobal(n);
                        Marshal.ReleaseComObject(s);
                        Match.Find(data, data.Length, cases);
                    }
                }
                catch (COMException) { }
            }
            Marshal.ReleaseComObject(list);
        }

        // These hold memory, also the memory of the proof itself, which knows every marker.
        static bool IsMemory(string path)
        {
            string name = path.Substring(Path.GetPathRoot(Environment.SystemDirectory).Length).ToLowerInvariant();
            return name == "pagefile.sys" || name == "swapfile.sys" || name == "hiberfil.sys";
        }

        static string Long(string path) { return path.StartsWith(@"\\") ? path : @"\\?\" + path; }

        // Searches the named files. What is locked is read from a shadow copy of the volume made now.
        public static List<Hit> Files(IEnumerable<string> paths)
        {
            List<Hit> hits = new List<Hit>();
            List<string> locked = new List<string>();
            System.Diagnostics.Stopwatch w = System.Diagnostics.Stopwatch.StartNew();
            foreach (string p in paths)
            {
                if (IsMemory(p)) { continue; }
                HashSet<string> cases = InFile(p);
                if (cases == null) { if (Exists(p)) { locked.Add(p); } continue; }
                foreach (string c in cases) { hits.Add(FileHit(c, p)); }
            }
            Spent("files", w);
            w.Restart();
            if (locked.Count > 0)
            {
                using (Shadow shadow = new Shadow())
                {
                    foreach (string p in locked)
                    {
                        HashSet<string> cases = InFile(shadow.Of(p));
                        if (cases == null && Exists(p)) { cases = InFile(p); }
                        if (cases == null) { Missed(p, Exists(p) || Exists(shadow.Of(p))); continue; }
                        foreach (string c in cases) { Hit h = FileHit(c, p); h.InUse = true; hits.Add(h); }
                    }
                }
                Spent("locked files", w);
            }
            return hits;
        }

        // A file that is gone, or a link that has no content of its own, has nothing to read. Anything else is a gap.
        static void Missed(string path, bool there)
        {
            lock (Unread) { if (there) { Unread.Add(path); } else { Gone++; } }
        }

        // Whether there is an ordinary file: not a directory, and not a link.
        static bool Exists(string p)
        {
            Native.FindData d;
            IntPtr h = Native.FindFirstFileExW(Long(p), 1, out d, 0, IntPtr.Zero, 0);
            if (h == Native.Invalid) { return false; }
            Native.FindClose(h);
            return (d.Attributes & 0x410) == 0;
        }

        static Hit FileHit(string name, string path)
        {
            return new Hit { Case = name, Kind = "file", Where = path, UserReadable = UsersCanRead(path) };
        }

        // Whether a standard user's groups are allowed to read the file by its own list.
        public static bool UsersCanRead(string path)
        {
            try { return UsersAllowed(File.GetAccessControl(path).GetAccessRules(true, true, typeof(SecurityIdentifier))); }
            catch (Exception) { return false; }
        }

        static bool UsersAllowed(AuthorizationRuleCollection rules)
        {
            foreach (FileSystemAccessRule r in rules)
            {
                string sid = r.IdentityReference.Value;
                // The last two are a domain's users and its computers.
                bool everyday = sid == "S-1-1-0" || sid == "S-1-5-11" || sid == "S-1-5-32-545" || sid == "S-1-5-4" || (sid.StartsWith("S-1-5-21-") && (sid.EndsWith("-513") || sid.EndsWith("-515")));
                if (everyday && r.AccessControlType == AccessControlType.Allow && (r.FileSystemRights & FileSystemRights.ReadData) != 0) { return true; }
            }
            return false;
        }

        // Every file on the system volume, from one shadow copy: also the ones a running system keeps locked, and the
        // registry's own files, which hold the keys that only SYSTEM may read.
        public static List<Hit> Volume()
        {
            List<Hit> hits = new List<Hit>();
            System.Diagnostics.Stopwatch w = System.Diagnostics.Stopwatch.StartNew();
            using (Shadow shadow = new Shadow())
            {
                System.Threading.Tasks.ParallelOptions four = new System.Threading.Tasks.ParallelOptions { MaxDegreeOfParallelism = 4 };
                System.Threading.Tasks.Parallel.ForEach(Below(shadow), four, delegate(string path)
                {
                    HashSet<string> cases = InFile(path);
                    lock (hits)
                    {
                        VolumeFiles++;
                        if (cases == null) { Missed(shadow.Live(path), Exists(path)); return; }
                        foreach (string c in cases) { hits.Add(FileHit(c, shadow.Live(path))); }
                    }
                });
            }
            Spent("volume", w);
            return hits;
        }

        static IEnumerable<string> Below(Shadow shadow)
        {
            Stack<string> todo = new Stack<string>();
            todo.Push(shadow.Root.TrimEnd('\\'));
            while (todo.Count > 0)
            {
                string dir = todo.Pop();
                Native.FindData d;
                IntPtr h = Native.FindFirstFileExW(dir + @"\*", 1, out d, 0, IntPtr.Zero, 2);
                if (h == Native.Invalid) { lock (Unread) { Unread.Add(shadow.Live(dir)); } continue; }
                do
                {
                    if (d.Name == "." || d.Name == "..") { continue; }
                    string path = dir + @"\" + d.Name;
                    if ((d.Attributes & 0x10) == 0) { if (!IsMemory(shadow.Live(path))) { yield return path; } }
                    else if ((d.Attributes & 0x400) == 0) { todo.Push(path); }
                } while (Native.FindNextFileW(h, out d));
                Native.FindClose(h);
            }
        }

        sealed class Shadow : IDisposable
        {
            readonly string id;
            readonly string drive = Path.GetPathRoot(Environment.SystemDirectory);
            internal readonly string Root;

            internal Shadow()
            {
                for (int attempt = 0; ; attempt++)
                {
                    using (ManagementClass c = new ManagementClass(@"\\.\root\cimv2:Win32_ShadowCopy"))
                    {
                        ManagementBaseObject args = c.GetMethodParameters("Create");
                        args["Volume"] = drive;
                        args["Context"] = "ClientAccessible";
                        ManagementBaseObject r = c.InvokeMethod("Create", args, null);
                        uint code = (uint)r["ReturnValue"];
                        if (code == 0) { id = (string)r["ShadowID"]; break; }
                        // Another shadow copy is being made: wait, but not for ever.
                        if (attempt == 5) { throw new IOException("No shadow copy of the system volume: " + code); }
                        System.Threading.Thread.Sleep(5000);
                    }
                }
                using (ManagementObject o = new ManagementObject("Win32_ShadowCopy.ID='" + id + "'")) { Root = (string)o["DeviceObject"] + @"\"; }
            }

            internal string Of(string live) { return Root + live.Substring(drive.Length); }
            internal string Live(string copy) { return copy.Length < Root.Length ? drive : drive + copy.Substring(Root.Length); }

            public void Dispose()
            {
                using (ManagementObject o = new ManagementObject("Win32_ShadowCopy.ID='" + id + "'")) { o.Delete(); }
            }
        }

        // ---- The change journal: which files anything touched since a point in time ----

        const uint QueryJournal = 0x000900F4, ReadJournal = 0x000900BB, CreateJournal = 0x000900E7;

        static IntPtr OpenVolume()
        {
            string drive = Path.GetPathRoot(Environment.SystemDirectory).TrimEnd('\\');
            IntPtr h = Native.CreateFileW(@"\\.\" + drive, Native.GENERIC_READ | 0x40000000, Native.SHARE_ALL, IntPtr.Zero, Native.OPEN_EXISTING, 0, IntPtr.Zero);
            if (h == Native.Invalid) { throw new System.ComponentModel.Win32Exception(); }
            return h;
        }

        static byte[] JournalData(IntPtr volume)
        {
            byte[] data = new byte[80];
            int n;
            if (!Native.DeviceIoControl(volume, QueryJournal, null, 0, data, data.Length, out n, IntPtr.Zero)) { throw new System.ComponentModel.Win32Exception(); }
            return data;
        }

        // Makes sure the journal is on and large enough for one run.
        public static void StartJournal()
        {
            IntPtr v = OpenVolume();
            try
            {
                byte[] want = new byte[16];
                BitConverter.GetBytes(512L << 20).CopyTo(want, 0);
                BitConverter.GetBytes(64L << 20).CopyTo(want, 8);
                int n;
                if (!Native.DeviceIoControl(v, CreateJournal, want, want.Length, null, 0, out n, IntPtr.Zero)) { throw new System.ComponentModel.Win32Exception(); }
            }
            finally { Native.CloseHandle(v); }
        }

        public static long JournalPosition()
        {
            IntPtr v = OpenVolume();
            try { return BitConverter.ToInt64(JournalData(v), 16); } finally { Native.CloseHandle(v); }
        }

        // Full paths of the files changed since the position. Files that are gone again are listed too: the search cannot
        // read them, but the proof can say that they existed.
        public static List<string> ChangedSince(long position)
        {
            Dictionary<string, string> parents = new Dictionary<string, string>();
            SortedSet<string> paths = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
            IntPtr v = OpenVolume();
            try
            {
                byte[] journal = JournalData(v);
                if (position < BitConverter.ToInt64(journal, 8)) { throw new IOException("The change journal no longer reaches back to the start."); }
                byte[] ask = new byte[40];
                BitConverter.GetBytes(0xFFFFFFFFu).CopyTo(ask, 8);
                Array.Copy(journal, 0, ask, 32, 8);
                byte[] data = new byte[1 << 20];
                while (true)
                {
                    BitConverter.GetBytes(position).CopyTo(ask, 0);
                    int n;
                    if (!Native.DeviceIoControl(v, ReadJournal, ask, ask.Length, data, data.Length, out n, IntPtr.Zero)) { throw new System.ComponentModel.Win32Exception(); }
                    if (n <= 8) { break; }
                    position = BitConverter.ToInt64(data, 0);
                    for (int at = 8; at < n; at += BitConverter.ToInt32(data, at))
                    {
                        // USN_RECORD_V2, the only version this request can return.
                        if (BitConverter.ToInt16(data, at + 4) != 2) { throw new IOException("Unexpected change record."); }
                        if ((BitConverter.ToUInt32(data, at + 52) & 0x10) != 0) { continue; }
                        string name = Encoding.Unicode.GetString(data, at + BitConverter.ToInt16(data, at + 58), BitConverter.ToInt16(data, at + 56));
                        byte[] parent = new byte[8];
                        Array.Copy(data, at + 16, parent, 0, 8);
                        string dir = ParentPath(v, parent, parents);
                        paths.Add(dir + @"\" + name);
                    }
                }
            }
            finally { Native.CloseHandle(v); }
            return new List<string>(paths);
        }

        static string ParentPath(IntPtr volume, byte[] id, Dictionary<string, string> known)
        {
            string key = Convert.ToBase64String(id), path;
            if (known.TryGetValue(key, out path)) { return path; }
            byte[] descriptor = new byte[24];
            BitConverter.GetBytes(24).CopyTo(descriptor, 0);
            id.CopyTo(descriptor, 8);
            IntPtr h = Native.OpenFileById(volume, descriptor, 0, Native.SHARE_ALL, IntPtr.Zero, Native.BACKUP);
            path = "(deleted directory)";
            if (h != Native.Invalid)
            {
                StringBuilder s = new StringBuilder(2048);
                int n = Native.GetFinalPathNameByHandleW(h, s, s.Capacity, 0);
                Native.CloseHandle(h);
                if (n > 0 && n < s.Capacity) { path = s.ToString().Replace(@"\\?\", "").TrimEnd('\\'); }
            }
            known[key] = path;
            return path;
        }

        // ---- The registry ----

        // Reads the values of every key written since the given time: Windows moves a key's time whenever one of its values
        // changes. DateTime.MinValue reads everything.
        public static List<Hit> Registry(DateTime since)
        {
            List<Hit> hits = new List<Hit>();
            System.Diagnostics.Stopwatch w = System.Diagnostics.Stopwatch.StartNew();
            written = since == DateTime.MinValue ? 0 : since.ToFileTimeUtc();
            // The first levels in order, then the many trees below them side by side.
            List<Tree> trees = new List<Tree>();
            Keys(new IntPtr(unchecked((int)0x80000002)), "HKLM", hits, 0, trees);
            Keys(new IntPtr(unchecked((int)0x80000003)), "HKU", hits, 0, trees);
            System.Threading.Tasks.Parallel.ForEach(trees, delegate(Tree t)
            {
                List<Hit> found = new List<Hit>();
                Keys(t.Key, t.Path, found, 0, null);
                Native.RegCloseKey(t.Key);
                lock (hits) { hits.AddRange(found); }
            });
            Spent("registry", w);
            return hits;
        }

        sealed class Tree { internal IntPtr Key; internal string Path; }
        static long written;

        static void Keys(IntPtr key, string path, List<Hit> hits, int depth, List<Tree> later)
        {
            int maxName, maxData, children;
            long time;
            if (Native.RegQueryInfoKeyW(key, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out children, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out maxName, out maxData, IntPtr.Zero, out time) != 0) { return; }
            if (time >= written) { Values(key, path, hits, maxName, maxData); }
            if (children == 0) { return; }
            StringBuilder sub = new StringBuilder(256);
            for (int i = 0; ; i++)
            {
                int n = 256;
                if (Native.RegEnumKeyExW(key, i, sub, ref n, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero) != 0) { break; }
                string s = sub.ToString();
                if (n >= Markers.Length) { foreach (string c in Match.InText(s)) { hits.Add(new Hit { Case = c, Kind = "registry", Where = path, UserReadable = path.StartsWith("HKLM") }); } }
                IntPtr child;
                // 0x20119: read, in the 64-bit view, which also holds WOW6432Node.
                if (depth < 200 && Native.RegOpenKeyExW(key, s, 8, 0x20119, out child) == 0)
                {
                    if (later != null && depth == 3) { later.Add(new Tree { Key = child, Path = path + @"\" + s }); continue; }
                    Keys(child, path + @"\" + s, hits, depth + 1, later);
                    Native.RegCloseKey(child);
                }
            }
        }

        static void Values(IntPtr key, string path, List<Hit> hits, int maxName, int maxData)
        {
            StringBuilder name = new StringBuilder(Math.Max(maxName, 255) + 2);
            byte[] data = new byte[maxData + 2];
            HashSet<string> cases = new HashSet<string>();
            for (int i = 0; ; i++)
            {
                int n = name.Capacity, size = data.Length;
                name.Length = 0;
                int r = Native.RegEnumValueW(key, i, name, ref n, IntPtr.Zero, IntPtr.Zero, data, ref size);
                // The value grew since the key was measured.
                if (r == 234) { data = new byte[size + 4096]; name = new StringBuilder(16500); i--; continue; }
                if (r != 0) { break; }
                System.Threading.Interlocked.Increment(ref ValuesRead);
                Match.Find(data, size, cases);
                if (n >= Markers.Length) { foreach (string c in Match.InText(name.ToString())) { cases.Add(c); } }
            }
            foreach (string c in cases) { hits.Add(new Hit { Case = c, Kind = "registry", Where = path, UserReadable = path.StartsWith("HKLM") }); }
        }

        // ---- Event logs ----

        public static List<Hit> Events(DateTime since)
        {
            Dictionary<string, Hit> hits = new Dictionary<string, Hit>();
            string query = "*[System[TimeCreated[@SystemTime>='" + since.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ") + "']]]";
            Regex binary = new Regex("<Binary>([0-9A-Fa-f]+)</Binary>");
            foreach (string log in EventLogSession.GlobalSession.GetLogNames())
            {
                try
                {
                    using (EventLogReader reader = new EventLogReader(new EventLogQuery(log, PathType.LogName, query)))
                    {
                        LogsRead++;
                        while (true)
                        {
                            using (EventRecord e = reader.ReadEvent())
                            {
                                if (e == null) { break; }
                                EventsRead++;
                                string xml = e.ToXml();
                                HashSet<string> cases = Match.InText(xml);
                                foreach (Match m in binary.Matches(xml))
                                {
                                    string hex = m.Groups[1].Value;
                                    byte[] raw = new byte[hex.Length / 2];
                                    for (int i = 0; i < raw.Length; i++) { raw[i] = Convert.ToByte(hex.Substring(2 * i, 2), 16); }
                                    Match.Find(raw, raw.Length, cases);
                                }
                                foreach (string c in cases)
                                {
                                    string where = log + ", event " + e.Id;
                                    hits[c + "|" + where] = new Hit { Case = c, Kind = "event", Where = where, UserReadable = log == "Application" || log == "System" };
                                }
                            }
                        }
                    }
                }
                catch (EventLogException) { }
                catch (UnauthorizedAccessException) { }
            }
            return new List<Hit>(hits.Values);
        }

        // ---- Process arguments ----

        public static List<Hit> Arguments()
        {
            List<Hit> hits = new List<Hit>();
            using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT ProcessId, Name, CommandLine FROM Win32_Process"))
            foreach (ManagementObject p in s.Get())
            {
                string line = p["CommandLine"] as string;
                if (line == null) { continue; }
                foreach (string c in Match.InText(line)) { hits.Add(new Hit { Case = c, Kind = "arguments", Where = (string)p["Name"], UserReadable = false }); }
            }
            return hits;
        }

        // ---- The search proves itself ----

        // Hides a marker in each encoding and across the end of a piece, and expects it back. Then expects nothing where
        // there is only the marker's start or another run's marker.
        public static void SelfTest(string directory)
        {
            string marker = Markers.For("self-test");
            byte[] utf8 = Encoding.UTF8.GetBytes(marker), utf16 = Encoding.Unicode.GetBytes(marker);
            List<byte[]> present = new List<byte[]>();
            present.Add(utf8);
            present.Add(utf16);
            present.Add(Encoding.UTF8.GetBytes(marker.ToLowerInvariant()));
            for (int shift = 0; shift < 3; shift++)
            {
                string lead = new string('x', shift);
                present.Add(Encoding.ASCII.GetBytes(Convert.ToBase64String(Encoding.UTF8.GetBytes(lead + marker + "yy"))));
                present.Add(Encoding.ASCII.GetBytes(Convert.ToBase64String(Encoding.Unicode.GetBytes(lead + marker + "yy"))));
                present.Add(Encoding.Unicode.GetBytes(Convert.ToBase64String(Encoding.Unicode.GetBytes(lead + marker + "yy"))));
            }
            string file = Path.Combine(directory, "self-test.bin");
            for (int i = 0; i < present.Count; i++)
            {
                foreach (int at in new int[] { 0, 777, Piece - 20, Piece + 5 })
                {
                    byte[] data = new byte[Piece + 4096];
                    present[i].CopyTo(data, at);
                    File.WriteAllBytes(file, data);
                    HashSet<string> cases = InFile(file);
                    if (cases == null || !cases.Contains("self-test")) { throw new InvalidOperationException("The search missed encoding " + i + " at " + at + "."); }
                }
            }
            string wrong = marker.Substring(0, 20) + new string('0', 12);
            File.WriteAllText(file, Markers.Prefix + " " + wrong + " " + Convert.ToBase64String(Encoding.Unicode.GetBytes(wrong)));
            if (InFile(file).Count != 0) { throw new InvalidOperationException("The search found a marker that is not there."); }
            File.Delete(file);
        }
    }
}
