# Windows test

Use a new VM with 2 to 4 GB of RAM and no personal accounts, because the image will be shared.

1. Install PowerShell 7.6.
2. Open three windows and leave each one running:

   ```text
   powershell -NoProfile -ExecutionPolicy Bypass -File target.ps1
   C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe -NoProfile -ExecutionPolicy Bypass -File target.ps1
   pwsh -NoProfile -ExecutionPolicy Bypass -File target.ps1
   ```

   They run .NET Framework 64-bit, .NET Framework 32-bit and .NET 10.
3. Start one at a time, because they share a temporary file name. Save the PID, runtime and SHA256 each one prints.
4. Capture the RAM. In VMware, suspend the VM and keep the `.vmem` and `.vmss` files together.
5. Run:

   ```text
   vol -f <image> windows.pslist
   vol -p plugins -f <image> windows.dotnet.Info
   vol -p plugins -f <image> windows.dotnet.Assemblies --no-file --dump
   vol -p plugins -f <image> windows.dotnet.Xview
   ```

Each window should show one assembly without a file, with the SHA256 it printed.
