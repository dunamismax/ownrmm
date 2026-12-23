// Writes small Windows Installer packages with Windows' own msi.dll, and runs them. No installer toolset is needed.
// C# 5, .NET Framework 4 (P4.4a). Table and action references: https://learn.microsoft.com/en-us/windows/win32/msi/
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Text;
using System.Threading;

namespace OwnRMMProof
{
    static class Msi
    {
        [DllImport("msi.dll", CharSet = CharSet.Unicode)] internal static extern int MsiOpenDatabaseW(string path, IntPtr mode, out int db);
        [DllImport("msi.dll", CharSet = CharSet.Unicode)] internal static extern int MsiDatabaseOpenViewW(int db, string sql, out int view);
        [DllImport("msi.dll")] internal static extern int MsiViewExecute(int view, int record);
        [DllImport("msi.dll")] internal static extern int MsiViewClose(int view);
        [DllImport("msi.dll")] internal static extern int MsiCreateRecord(int fields);
        [DllImport("msi.dll", CharSet = CharSet.Unicode)] internal static extern int MsiRecordSetStringW(int record, int field, string value);
        [DllImport("msi.dll")] internal static extern int MsiRecordSetInteger(int record, int field, int value);
        [DllImport("msi.dll", CharSet = CharSet.Unicode)] internal static extern int MsiRecordSetStreamW(int record, int field, string path);
        [DllImport("msi.dll")] internal static extern int MsiDatabaseCommit(int db);
        [DllImport("msi.dll")] internal static extern int MsiCloseHandle(int h);
        [DllImport("msi.dll", CharSet = CharSet.Unicode)] internal static extern int MsiGetSummaryInformationW(int db, string path, int updates, out int info);
        [DllImport("msi.dll", CharSet = CharSet.Unicode)] internal static extern int MsiSummaryInfoSetPropertyW(int info, int id, int type, int number, IntPtr time, string text);
        [DllImport("msi.dll")] internal static extern int MsiSummaryInfoPersist(int info);
        [DllImport("msi.dll", CharSet = CharSet.Unicode)] internal static extern int MsiDatabaseGenerateTransformW(int db, int reference, string transform, int r1, int r2);
        [DllImport("msi.dll", CharSet = CharSet.Unicode)] internal static extern int MsiCreateTransformSummaryInfoW(int db, int reference, string transform, int errors, int validation);
        [DllImport("msi.dll", CharSet = CharSet.Unicode)] internal static extern int MsiInstallProductW(string package, string properties);
        [DllImport("msi.dll")] internal static extern int MsiSetInternalUI(int level, IntPtr window);
        [DllImport("msi.dll", CharSet = CharSet.Unicode)] internal static extern int MsiEnableLogW(int mode, string file, int attributes);
        internal delegate int Handler(IntPtr context, uint type, IntPtr message);
        [DllImport("msi.dll", CharSet = CharSet.Unicode)] internal static extern IntPtr MsiSetExternalUIW(Handler handler, int filter, IntPtr context);

        internal static void Check(int code, string what) { if (code != 0) { throw new InvalidOperationException(what + " failed with " + code + "."); } }
    }

    // One package, described row by row.
    public sealed class Package
    {
        readonly List<string> sql = new List<string>();
        readonly List<object[]> rows = new List<object[]>();
        public readonly string ProductCode = Guid.NewGuid().ToString("B").ToUpperInvariant();
        readonly string caseName;

        public Package(string caseName) { this.caseName = caseName; }

        public void Table(string create) { rows.Add(new object[] { create }); }

        // A value that starts with @ names a file whose bytes go into the column. {marker} becomes the case's marker.
        public void Row(string table, string columns, object[] values)
        {
            string[] names = columns.Split(',');
            StringBuilder s = new StringBuilder("INSERT INTO `" + table + "` (");
            for (int i = 0; i < names.Length; i++) { s.Append(i == 0 ? "`" : ", `").Append(names[i]).Append('`'); }
            s.Append(") VALUES (");
            for (int i = 0; i < names.Length; i++) { s.Append(i == 0 ? "?" : ", ?"); }
            object[] row = new object[values.Length + 1];
            row[0] = s.Append(")").ToString();
            values.CopyTo(row, 1);
            rows.Add(row);
        }

        public void Write(string path)
        {
            int db;
            Msi.Check(Msi.MsiOpenDatabaseW(path, new IntPtr(3), out db), "Creating " + Path.GetFileName(path));
            try
            {
                foreach (object[] row in rows) { Run(db, row); }
                int info;
                Msi.Check(Msi.MsiGetSummaryInformationW(db, null, 10, out info), "Summary information");
                Summary(info, 1, 2, 1252, null);
                Summary(info, 2, 30, 0, "Installation Database");
                Summary(info, 3, 30, 0, "OwnRMM provisioning proof");
                Summary(info, 4, 30, 0, "OwnRMM");
                Summary(info, 7, 30, 0, "x64;1033");
                Summary(info, 9, 30, 0, Guid.NewGuid().ToString("B").ToUpperInvariant());
                Summary(info, 14, 3, 500, null);
                Summary(info, 15, 3, 2, null); // compressed, long file names, needs elevation
                Msi.Check(Msi.MsiSummaryInfoPersist(info), "Summary information");
                Msi.MsiCloseHandle(info);
                Msi.Check(Msi.MsiDatabaseCommit(db), "Commit");
            }
            finally { Msi.MsiCloseHandle(db); }
        }

        static void Summary(int info, int id, int type, int number, string text)
        {
            Msi.Check(Msi.MsiSummaryInfoSetPropertyW(info, id, type, number, IntPtr.Zero, text), "Summary property " + id);
        }

        void Run(int db, object[] row)
        {
            int view, record = 0;
            Msi.Check(Msi.MsiDatabaseOpenViewW(db, (string)row[0], out view), "SQL " + row[0]);
            if (row.Length > 1)
            {
                record = Msi.MsiCreateRecord(row.Length - 1);
                for (int i = 1; i < row.Length; i++)
                {
                    object v = row[i];
                    if (v == null) { continue; }
                    string s = v as string;
                    if (s == null) { Msi.Check(Msi.MsiRecordSetInteger(record, i, Convert.ToInt32(v)), "Integer"); }
                    else if (s.StartsWith("@")) { Msi.Check(Msi.MsiRecordSetStreamW(record, i, s.Substring(1)), "Stream"); }
                    else { Msi.Check(Msi.MsiRecordSetStringW(record, i, Markers.Fill(caseName, s)), "String"); }
                }
            }
            int r = Msi.MsiViewExecute(view, record);
            if (record != 0) { Msi.MsiCloseHandle(record); }
            Msi.MsiViewClose(view);
            Msi.MsiCloseHandle(view);
            Msi.Check(r, "SQL " + row[0]);
        }

        // A copy of a finished package that also runs one more action as LocalSystem, at one place in its script.
        public static void AddAction(string package, string copy, string line, int at)
        {
            File.Copy(package, copy);
            int db;
            Msi.Check(Msi.MsiOpenDatabaseW(copy, new IntPtr(1), out db), "Opening the copy");
            Package p = new Package("");
            p.Run(db, new object[] { "INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES (?, ?, ?, ?)", "Hold", 3106, "TARGETDIR", line });
            p.Run(db, new object[] { "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES (?, ?, ?)", "Hold", "NOT Installed", at });
            Msi.Check(Msi.MsiDatabaseCommit(db), "Commit");
            Msi.MsiCloseHandle(db);
        }

        // A transform that adds one property to the package.
        public void WriteTransform(string package, string transform, string property, string value)
        {
            string copy = transform + ".tmp.msi";
            File.Copy(package, copy, true);
            int reference, db;
            Msi.Check(Msi.MsiOpenDatabaseW(package, IntPtr.Zero, out reference), "Opening the package");
            Msi.Check(Msi.MsiOpenDatabaseW(copy, new IntPtr(1), out db), "Opening the copy");
            Run(db, new object[] { "INSERT INTO `Property` (`Property`, `Value`) VALUES (?, ?)", property, value });
            Msi.Check(Msi.MsiDatabaseCommit(db), "Commit");
            Msi.Check(Msi.MsiDatabaseGenerateTransformW(db, reference, transform, 0, 0), "Transform");
            Msi.Check(Msi.MsiCreateTransformSummaryInfoW(db, reference, transform, 0, 0), "Transform summary");
            Msi.MsiCloseHandle(db);
            Msi.MsiCloseHandle(reference);
            File.Delete(copy);
        }
    }

    // One installation in progress.
    public sealed class Run
    {
        Process process;
        Thread thread;
        int apiResult = -1;
        volatile bool cancel;
        Msi.Handler keep;

        // The arguments are a template: only here does {marker} become the marker.
        public static Run Start(string caseName, string program, string arguments)
        {
            ProcessStartInfo p = new ProcessStartInfo(program, Markers.Fill(caseName, arguments));
            p.UseShellExecute = false;
            Run r = new Run();
            r.process = Process.Start(p);
            return r;
        }

        // Gives the marker to a program on its standard input.
        public static int Pipe(string caseName, string program, string arguments, string text)
        {
            ProcessStartInfo p = new ProcessStartInfo(program, arguments);
            p.UseShellExecute = false;
            p.RedirectStandardInput = true;
            using (Process child = Process.Start(p))
            {
                child.StandardInput.WriteLine(Markers.Fill(caseName, text));
                child.StandardInput.Close();
                child.WaitForExit();
                return child.ExitCode;
            }
        }

        // The same installation through the Windows Installer API, so that no process has the properties as arguments.
        public static Run StartApi(string caseName, string package, string properties, string log)
        {
            Run r = new Run();
            string filled = Markers.Fill(caseName, properties);
            r.thread = new Thread(delegate()
            {
                r.keep = new Msi.Handler(r.OnMessage);
                Msi.MsiSetInternalUI(2, IntPtr.Zero);
                Msi.MsiEnableLogW(0x3FFF, log, 0);
                Msi.MsiSetExternalUIW(r.keep, 0x1F7F, IntPtr.Zero);
                r.apiResult = Msi.MsiInstallProductW(package, filled);
                Msi.MsiSetExternalUIW(null, 0, IntPtr.Zero);
                Msi.MsiEnableLogW(0, null, 0);
            });
            r.thread.Start();
            return r;
        }

        // What a person's click on Cancel does: the next message the installer sends gets IDCANCEL for an answer.
        int OnMessage(IntPtr context, uint type, IntPtr message) { return cancel ? 2 : 0; }
        public void Cancel() { cancel = true; }

        public bool HasExited { get { return process != null ? process.HasExited : !thread.IsAlive; } }

        public int Wait(int seconds)
        {
            if (process != null)
            {
                if (!process.WaitForExit(seconds * 1000)) { throw new TimeoutException("The installation did not end."); }
                return process.ExitCode;
            }
            if (!thread.Join(seconds * 1000)) { throw new TimeoutException("The installation did not end."); }
            return apiResult;
        }

        // Creates the one-time input with its list set from the start. {marker} in its text becomes the marker.
        public static void WriteInput(string caseName, string path, string sddl, string text)
        {
            FileSecurity acl = new FileSecurity();
            acl.SetSecurityDescriptorSddlForm(sddl);
            byte[] b = Encoding.ASCII.GetBytes(Markers.Fill(caseName, text));
            using (FileStream f = new FileStream(path, FileMode.CreateNew, FileSystemRights.Write, FileShare.None, 4096, FileOptions.WriteThrough, acl))
            {
                f.Write(b, 0, b.Length);
            }
        }

        public static bool Holds(string caseName, string path)
        {
            return File.Exists(path) && File.ReadAllText(path).Contains(Markers.For(caseName));
        }

        // Appends the marker to a copy of a program, as a build that put a secret into its installer would.
        public static void AppendTo(string caseName, string source, string copy)
        {
            File.Copy(source, copy, true);
            using (FileStream f = new FileStream(copy, FileMode.Append)) { byte[] b = Encoding.ASCII.GetBytes(Markers.For(caseName)); f.Write(b, 0, b.Length); }
        }

        public static void WriteScript(string caseName, string path, string template)
        {
            File.WriteAllText(path, Markers.Fill(caseName, template), Encoding.UTF8);
        }
    }
}
