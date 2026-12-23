# Reads one enrollment input from standard input and writes it to a new file that only SYSTEM and Administrators can read.
# It uses no cmdlet for the value: with module logging on, Windows PowerShell writes every cmdlet's parameters to its event
# log, and a transcript keeps whatever reaches the output (P4.4a). Part of the proof, not a product script.
param([string]$Path)
$ErrorActionPreference = 'Stop'
$acl = [System.Security.AccessControl.FileSecurity]::new()
$acl.SetSecurityDescriptorSddlForm('O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)')
$bytes = [System.Text.Encoding]::ASCII.GetBytes([Console]::In.ReadLine())
$file = [System.IO.FileStream]::new($Path, 'CreateNew', 'Write', 'None', 4096, 'WriteThrough', $acl)
try { $file.Write($bytes, 0, $bytes.Length) } finally { $file.Dispose(); [Array]::Clear($bytes, 0, $bytes.Length) }
