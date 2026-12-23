// The program the test packages install and run as LocalSystem. It stands in for the agent's installing service: it takes
// a reference to a protected file, never the input itself, and prints nothing about what it read. C# 5, .NET Framework 4,
// because every supported Windows has that compiler (P4.4a).
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;

static class Payload
{
    const string ProtectedDirectory = "O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    const string ProtectedFile = "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)";

    static int Main(string[] args)
    {
        try
        {
            string verb = args.Length > 0 ? args[0] : "";
            Dictionary<string, string> o = new Dictionary<string, string>();
            for (int i = 1; i + 1 < args.Length; i += 2) { o[args[i]] = args[i + 1]; }
            switch (verb)
            {
                case "prepare": Prepare(o["--state"]); return 0;
                case "stage": Stage(o["--input"], o["--state"]); return 0;
                case "finish": Erase(o["--input"]); return 0;
                case "undo": Erase(Path.Combine(o["--state"], "enroll.staged")); return 0;
                case "clean": if (Directory.Exists(o["--state"])) { Directory.Delete(o["--state"], true); } return 0;
                case "hold": return Hold(o["--signal"]);
                case "ask": return Ask(o["--input"], o["--title"], o["--run"], o["--with"]);
                case "fail": return 9;
                case "ignore": return 0;
                default: return 2;
            }
        }
        catch (UnauthorizedAccessException) { return 5; }
        catch (IOException) { return 6; }
        catch (KeyNotFoundException) { return 2; }
    }

    static void Prepare(string state)
    {
        DirectorySecurity acl = new DirectorySecurity();
        acl.SetSecurityDescriptorSddlForm(ProtectedDirectory);
        Directory.CreateDirectory(state, acl);
        // A directory that was already there keeps its own list unless it is set again.
        new DirectoryInfo(state).SetAccessControl(acl);
    }

    static void Stage(string input, string state)
    {
        byte[] bytes;
        // One handle for the checks and the read, so nothing can be swapped in between.
        using (FileStream f = new FileStream(input, FileMode.Open, FileSystemRights.Read, FileShare.Read, 4096, FileOptions.None))
        {
            if ((File.GetAttributes(input) & FileAttributes.ReparsePoint) != 0) { throw new UnauthorizedAccessException(); }
            RequireProtected(f.GetAccessControl());
            if (f.Length < 1 || f.Length > 1024) { throw new IOException(); }
            bytes = new byte[f.Length];
            int n = 0;
            while (n < bytes.Length)
            {
                int got = f.Read(bytes, n, bytes.Length - n);
                if (got == 0) { throw new IOException(); }
                n += got;
            }
        }
        Prepare(state);
        FileSecurity acl = new FileSecurity();
        acl.SetSecurityDescriptorSddlForm(ProtectedFile);
        using (FileStream f = new FileStream(Path.Combine(state, "enroll.staged"), FileMode.Create, FileSystemRights.Write, FileShare.None, 4096, FileOptions.WriteThrough, acl))
        {
            f.Write(bytes, 0, bytes.Length);
            f.Flush(true);
        }
        Array.Clear(bytes, 0, bytes.Length);
    }

    static void RequireProtected(FileSecurity acl)
    {
        SecurityIdentifier system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        SecurityIdentifier admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        SecurityIdentifier owner = (SecurityIdentifier)acl.GetOwner(typeof(SecurityIdentifier));
        if (!acl.AreAccessRulesProtected || !(owner == system || owner == admins)) { throw new UnauthorizedAccessException(); }
        foreach (FileSystemAccessRule r in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            SecurityIdentifier who = (SecurityIdentifier)r.IdentityReference;
            if (r.AccessControlType == AccessControlType.Allow && who != system && who != admins) { throw new UnauthorizedAccessException(); }
        }
    }

    static void Erase(string path)
    {
        if (!File.Exists(path)) { return; }
        using (FileStream f = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None))
        {
            byte[] zeros = new byte[f.Length];
            f.Write(zeros, 0, zeros.Length);
            f.Flush(true);
        }
        File.Delete(path);
    }

    // Stops the installation while its working files are on the disk, until the proof has searched them.
    static int Hold(string signal)
    {
        File.WriteAllText(Path.Combine(signal, "held"), "held");
        DateTime until = DateTime.UtcNow.AddMinutes(8);
        while (DateTime.UtcNow < until)
        {
            if (File.Exists(Path.Combine(signal, "go"))) { return 0; }
            Thread.Sleep(100);
        }
        return 8;
    }

    // ---- A person at the keyboard ----

    delegate bool EnumProc(IntPtr window, IntPtr context);
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc p, IntPtr c);
    [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr parent, EnumProc p, IntPtr c);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassNameW(IntPtr w, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowTextW(IntPtr w, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr SendMessageW(IntPtr w, uint m, IntPtr wp, IntPtr lp);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern bool PostMessageW(IntPtr w, uint m, IntPtr wp, IntPtr lp);

    // Starts an installation that shows its own window, types the input into the password field and presses the button.
    static int Ask(string input, string title, string program, string arguments)
    {
        string text = File.ReadAllText(input);
        Erase(input);
        ProcessStartInfo start = new ProcessStartInfo(program, arguments.Replace('\'', '"'));
        start.UseShellExecute = false;
        using (Process p = Process.Start(start))
        {
            DateTime until = DateTime.UtcNow.AddSeconds(60);
            while (!TypeInto(title, text))
            {
                if (p.HasExited || DateTime.UtcNow > until) { return 7; }
                Thread.Sleep(200);
            }
            p.WaitForExit();
            return p.ExitCode;
        }
    }

    static bool TypeInto(string title, string text)
    {
        IntPtr dialog = IntPtr.Zero, edit = IntPtr.Zero, button = IntPtr.Zero;
        EnumWindows(delegate(IntPtr w, IntPtr c)
        {
            StringBuilder s = new StringBuilder(256);
            GetWindowTextW(w, s, 256);
            if (s.ToString() == title) { dialog = w; }
            return dialog == IntPtr.Zero;
        }, IntPtr.Zero);
        if (dialog == IntPtr.Zero) { return false; }
        EnumChildWindows(dialog, delegate(IntPtr w, IntPtr c)
        {
            StringBuilder s = new StringBuilder(256);
            GetClassNameW(w, s, 256);
            string cls = s.ToString();
            if (cls.IndexOf("Edit", StringComparison.OrdinalIgnoreCase) >= 0) { edit = w; }
            if (cls == "Button") { button = w; }
            return true;
        }, IntPtr.Zero);
        if (edit == IntPtr.Zero || button == IntPtr.Zero) { return false; }
        foreach (char ch in text) { SendMessageW(edit, 0x102, new IntPtr(ch), IntPtr.Zero); }
        PostMessageW(button, 0xF5, IntPtr.Zero, IntPtr.Zero);
        return true;
    }
}
