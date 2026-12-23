// Reads and writes Windows Installer databases with Windows' own msi.dll (Q-148). C# 5, .NET Framework 4, which every
// supported Windows has. https://learn.microsoft.com/en-us/windows/win32/msi/installer-functions
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

namespace OwnRMMSetup
{
    public sealed class Database : IDisposable
    {
        [DllImport("msi.dll", CharSet = CharSet.Unicode)] static extern int MsiOpenDatabaseW(string path, IntPtr mode, out int db);
        [DllImport("msi.dll", CharSet = CharSet.Unicode)] static extern int MsiDatabaseOpenViewW(int db, string sql, out int view);
        [DllImport("msi.dll")] static extern int MsiViewExecute(int view, int record);
        [DllImport("msi.dll")] static extern int MsiViewFetch(int view, out int record);
        [DllImport("msi.dll")] static extern int MsiCreateRecord(int fields);
        [DllImport("msi.dll")] static extern int MsiRecordGetFieldCount(int record);
        [DllImport("msi.dll", CharSet = CharSet.Unicode)] static extern int MsiRecordSetStringW(int record, int field, string value);
        [DllImport("msi.dll")] static extern int MsiRecordSetInteger(int record, int field, int value);
        [DllImport("msi.dll", CharSet = CharSet.Unicode)] static extern int MsiRecordSetStreamW(int record, int field, string path);
        [DllImport("msi.dll")] static extern int MsiRecordReadStream(int record, int field, byte[] data, ref int size);
        [DllImport("msi.dll", CharSet = CharSet.Unicode)] static extern int MsiRecordGetStringW(int record, int field, StringBuilder value, ref int size);
        [DllImport("msi.dll")] static extern int MsiDatabaseCommit(int db);
        [DllImport("msi.dll")] static extern int MsiCloseHandle(int handle);
        [DllImport("msi.dll", CharSet = CharSet.Unicode)] static extern int MsiGetSummaryInformationW(int db, string path, int updates, out int info);
        [DllImport("msi.dll", CharSet = CharSet.Unicode)] static extern int MsiSummaryInfoSetPropertyW(int info, int id, int type, int number, IntPtr time, string text);
        [DllImport("msi.dll", CharSet = CharSet.Unicode)] static extern int MsiSummaryInfoGetPropertyW(int info, int id, out int type, out int number, out long time, StringBuilder text, ref int size);
        [DllImport("msi.dll")] static extern int MsiSummaryInfoPersist(int info);
        [DllImport("msi.dll", CharSet = CharSet.Unicode)] static extern int MsiDatabaseGenerateTransformW(int db, int reference, string transform, int r1, int r2);
        [DllImport("msi.dll", CharSet = CharSet.Unicode)] static extern int MsiCreateTransformSummaryInfoW(int db, int reference, string transform, int errors, int validation);
        [DllImport("msi.dll", CharSet = CharSet.Unicode)] static extern int MsiDatabaseMergeW(int db, int other, string table);
        [DllImport("msi.dll", CharSet = CharSet.Unicode)] static extern int MsiGetFileHashW(string path, int options, ref FileHash hash);

        [StructLayout(LayoutKind.Sequential)]
        struct FileHash { public int Size; public int Part1; public int Part2; public int Part3; public int Part4; }

        public const int ReadOnly = 0, Change = 1, Create = 3;
        int db;

        public Database(string path, int mode) { Check(MsiOpenDatabaseW(path, new IntPtr(mode), out db), "Opening " + path); }
        public void Dispose() { if (db != 0) { MsiCloseHandle(db); db = 0; } }
        public void Commit() { Check(MsiDatabaseCommit(db), "Saving the package"); }

        static void Check(int code, string what) { if (code != 0) { throw new InvalidOperationException(what + " failed with " + code + "."); } }

        // Runs one statement. Its question marks take the values in turn; a value that starts with @ names a file whose
        // bytes go into the column.
        public void Run(string sql, params object[] values)
        {
            int view, record = 0;
            Check(MsiDatabaseOpenViewW(db, sql, out view), sql);
            try
            {
                if (values != null && values.Length > 0)
                {
                    record = MsiCreateRecord(values.Length);
                    for (int i = 0; i < values.Length; i++)
                    {
                        string text = values[i] as string;
                        if (values[i] == null) { continue; }
                        if (text == null) { Check(MsiRecordSetInteger(record, i + 1, Convert.ToInt32(values[i])), sql); }
                        else if (text.StartsWith("@")) { Check(MsiRecordSetStreamW(record, i + 1, text.Substring(1)), sql); }
                        else { Check(MsiRecordSetStringW(record, i + 1, text), sql); }
                    }
                }
                Check(MsiViewExecute(view, record), sql);
            }
            finally
            {
                if (record != 0) { MsiCloseHandle(record); }
                MsiCloseHandle(view);
            }
        }

        // Every row that a query gives, as text.
        public string[][] Rows(string sql)
        {
            List<string[]> rows = new List<string[]>();
            Fetch(sql, delegate(int record)
            {
                string[] row = new string[MsiRecordGetFieldCount(record)];
                for (int i = 0; i < row.Length; i++)
                {
                    int size = 0;
                    MsiRecordGetStringW(record, i + 1, new StringBuilder(0), ref size);
                    StringBuilder text = new StringBuilder(++size);
                    Check(MsiRecordGetStringW(record, i + 1, text, ref size), sql);
                    row[i] = text.ToString();
                }
                rows.Add(row);
            });
            return rows.ToArray();
        }

        // The bytes in the first column of the one row that a query gives.
        public byte[] Stream(string sql)
        {
            List<byte> all = new List<byte>();
            Fetch(sql, delegate(int record)
            {
                byte[] part = new byte[1 << 16];
                for (int size = part.Length; ; size = part.Length)
                {
                    Check(MsiRecordReadStream(record, 1, part, ref size), sql);
                    if (size == 0) { return; }
                    byte[] got = new byte[size];
                    Array.Copy(part, got, size);
                    all.AddRange(got);
                }
            });
            return all.ToArray();
        }

        void Fetch(string sql, Action<int> each)
        {
            int view, record;
            Check(MsiDatabaseOpenViewW(db, sql, out view), sql);
            try
            {
                Check(MsiViewExecute(view, 0), sql);
                for (;;)
                {
                    int code = MsiViewFetch(view, out record);
                    if (code == 259) { return; } // no more rows
                    Check(code, sql);
                    try { each(record); } finally { MsiCloseHandle(record); }
                }
            }
            finally { MsiCloseHandle(view); }
        }

        // The summary information. Values are text or whole numbers. Times are left out, so that a build repeats.
        public void SetSummary(System.Collections.IDictionary values)
        {
            int info;
            Check(MsiGetSummaryInformationW(db, null, values.Count, out info), "Summary information");
            try
            {
                foreach (System.Collections.DictionaryEntry v in values)
                {
                    int id = Convert.ToInt32(v.Key);
                    string text = v.Value as string;
                    int code = text != null
                        ? MsiSummaryInfoSetPropertyW(info, id, 30, 0, IntPtr.Zero, text)
                        : MsiSummaryInfoSetPropertyW(info, id, id == 1 ? 2 : 3, Convert.ToInt32(v.Value), IntPtr.Zero, null);
                    Check(code, "Summary property " + id);
                }
                Check(MsiSummaryInfoPersist(info), "Summary information");
            }
            finally { MsiCloseHandle(info); }
        }

        public string Summary(int id)
        {
            int info, type, number, size = 1024;
            long time;
            StringBuilder text = new StringBuilder(size);
            Check(MsiGetSummaryInformationW(db, null, 0, out info), "Summary information");
            try { Check(MsiSummaryInfoGetPropertyW(info, id, out type, out number, out time, text, ref size), "Summary property " + id); }
            finally { MsiCloseHandle(info); }
            return type == 30 ? text.ToString() : type == 0 ? "" : type == 64 ? "time" : number.ToString();
        }

        // Writes what makes `reference` into this database, for TRANSFORMS= and for Group Policy.
        public void WriteTransform(Database reference, string path)
        {
            Check(MsiDatabaseGenerateTransformW(db, reference.db, path, 0, 0), "Writing the transform");
            Check(MsiCreateTransformSummaryInfoW(db, reference.db, path, 0, 0), "Writing the transform");
        }

        delegate int Handler(IntPtr context, uint type, IntPtr message);
        [DllImport("msi.dll", CharSet = CharSet.Unicode)] static extern int MsiOpenPackageExW(string path, int options, out int product);
        [DllImport("msi.dll", CharSet = CharSet.Unicode)] static extern int MsiDoActionW(int product, string action);
        [DllImport("msi.dll")] static extern int MsiSetInternalUI(int level, IntPtr window);
        [DllImport("msi.dll", CharSet = CharSet.Unicode)] static extern IntPtr MsiSetExternalUIW(Handler handler, int filter, IntPtr context);

        // Runs the consistency rules of a .cub file on a copy of a package. Each finding is "ICEnn <tab> type <tab> text",
        // with type 0 for a rule that failed to run, 1 for an error, 2 for a warning and 3 for information.
        // https://learn.microsoft.com/en-us/windows/win32/msi/package-validation
        public static string[] Validate(string copy, string cub, out string[] ran)
        {
            List<string> said = new List<string>(), rules = new List<string>();
            using (Database db = new Database(copy, Change))
            {
                using (Database from = new Database(cub, ReadOnly))
                {
                    // Both have a Property and a _Validation table. Where their rows differ, the package's stay.
                    int merged = MsiDatabaseMergeW(db.db, from.db, "Conflicts");
                    if (merged != 0)
                    {
                        foreach (string[] r in db.Rows("SELECT `Table` FROM `Conflicts`"))
                        {
                            if (r[0] != "_Validation" && r[0] != "Property") { throw new InvalidOperationException("The rules do not go with the table " + r[0] + "."); }
                        }
                        db.Run("DROP TABLE `Conflicts`");
                    }
                }
                foreach (string[] r in db.Rows("SELECT `Action` FROM `_ICESequence` ORDER BY `Sequence`")) { rules.Add(r[0]); }
                db.Commit();
            }
            Handler keep = delegate(IntPtr c, uint type, IntPtr message)
            {
                if ((type & 0xFF000000) == 0x03000000 && message != IntPtr.Zero) { said.Add(Marshal.PtrToStringUni(message)); }
                return 1;
            };
            MsiSetInternalUI(2, IntPtr.Zero);
            MsiSetExternalUIW(keep, 1 << 3, IntPtr.Zero);
            int product = 0;
            try
            {
                Check(MsiOpenPackageExW(copy, 0, out product), "Opening the copy");
                foreach (string rule in rules)
                {
                    int code = MsiDoActionW(product, rule);
                    if (code != 0) { said.Add(rule + "\t0\tended with " + code); }
                }
            }
            finally
            {
                if (product != 0) { MsiCloseHandle(product); }
                MsiSetExternalUIW(null, 0, IntPtr.Zero);
                GC.KeepAlive(keep);
            }
            ran = rules.ToArray();
            return said.ToArray();
        }

        public static int[] HashOf(string path)
        {
            FileHash hash = new FileHash();
            hash.Size = Marshal.SizeOf(typeof(FileHash));
            Check(MsiGetFileHashW(path, 0, ref hash), "Hashing " + path);
            return new int[] { hash.Part1, hash.Part2, hash.Part3, hash.Part4 };
        }
    }
}
