# Windows test

This test checks the plugins against a real Windows memory image. You start three small PowerShell processes, capture the computer's RAM, and send back the capture together with what the processes printed.

There are two ways to do it:

- **[On a real PC](#on-a-real-pc).** Quick, and good for a private test. The capture holds whatever is in that PC's memory, so it must stay private.
- **[In a clean VM](#in-a-clean-vm).** Takes longer to set up, but the capture holds nothing personal and can be shared.

## What the test does

[`target.ps1`](target.ps1) is 20 lines and harmless. It compiles a tiny class that only returns a string, reads the resulting DLL into memory, deletes the file, loads the class from memory, prints four lines, and then waits. It changes nothing else on the computer and does not use the network.

Running it under three versions of PowerShell covers three .NET runtimes:

| Window | Program | Runtime |
|---|---|---|
| 1 | Windows PowerShell, 64-bit | .NET Framework, 64-bit |
| 2 | Windows PowerShell, 32-bit | .NET Framework, 32-bit |
| 3 | PowerShell 7.6 | .NET 10 |

The plugins should later find one hidden assembly in each of the three processes.

## On a real PC

### Before you start

- **The capture is a copy of everything in the PC's memory.** That can include passwords, messages and open documents. Restart the PC first and open nothing else, so that it holds as little as possible. Only send the capture to someone you trust, and ask them to delete it when the test is done.
- **The PC must be 64-bit Intel or AMD.** Open Settings, then System, then About. "System type" should say `x64-based processor`. An ARM PC will not work.
- **You need an administrator account** for the capture step.
- **The capture is as large as the PC's RAM,** so 16 GB of RAM gives a 16 GB file. Have that much free space on the PC or on a USB drive. A USB drive must be formatted exFAT or NTFS, because FAT32 cannot hold a file over 4 GB.

### 1. Get the files

Open Windows PowerShell from the Start menu and run these lines:

```powershell
mkdir C:\dotnet-test; cd C:\dotnet-test
curl.exe -LO https://raw.githubusercontent.com/Enoch208/vol3-dotnet/main/demo/windows/target.ps1
curl.exe -LO https://github.com/Velocidex/WinPmem/releases/download/v4.0.rc1/winpmem_mini_x64_rc2.exe
curl.exe -LO https://github.com/PowerShell/PowerShell/releases/download/v7.6.11/PowerShell-7.6.11-win-x64.zip
Expand-Archive PowerShell-7.6.11-win-x64.zip pwsh76
```

This downloads the test script, WinPmem (an open-source tool that captures RAM) and a portable copy of PowerShell 7.6. Nothing is installed.

### 2. Start the three test processes

Open three separate PowerShell windows and run one command in each. Wait until a window prints `READY` before you start the next one, and leave all three open.

Window 1:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File C:\dotnet-test\target.ps1
```

Window 2:

```powershell
C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\dotnet-test\target.ps1
```

Window 3:

```powershell
C:\dotnet-test\pwsh76\pwsh.exe -NoProfile -ExecutionPolicy Bypass -File C:\dotnet-test\target.ps1
```

Each window prints something like this and then waits:

```text
ran:https://c2.example.invalid/checkin
Runtime    4.0.30319.42000
Assemblies 12
SHA256     <64 characters>
READY      PID 4812
```

**Copy or photograph the output of all three windows.** The `PID` and `SHA256` lines are what the results get checked against.

### 3. Capture the RAM

Open a fourth window as administrator: right-click the Start button and choose Terminal (Admin) or Windows PowerShell (Admin). Then run:

```powershell
C:\dotnet-test\winpmem_mini_x64_rc2.exe C:\dotnet-test\windows.raw
```

To write straight to a USB drive, replace `C:\dotnet-test\windows.raw` with a path on it, such as `E:\windows.raw`.

It takes a few minutes. When it finishes, `windows.raw` should be about the size of the PC's RAM.

If Windows blocks the tool or it reports a driver error, do not turn off any security setting. Stop there and report the exact message.

### 4. Send it back and clean up

Send two things:

1. The output of the three windows from step 2.
2. The file `windows.raw`.

To send the file over the internet, compress it first. This uses the `tar` that is built into Windows:

```powershell
tar.exe -czf C:\dotnet-test\windows.tgz -C C:\dotnet-test windows.raw
```

Then close the three test windows and delete the `C:\dotnet-test` folder.

## In a clean VM

Use this when the capture will be shared, for example as a published sample.

1. Make a new 64-bit Windows 10 or 11 VM with 2 to 4 GB of RAM. Do not sign in to any personal account in it.
2. Inside the VM, follow steps 1 and 2 of [On a real PC](#on-a-real-pc).
3. Capture the RAM. Either follow step 3 inside the VM, or use the hypervisor: in VMware, suspend the VM and keep the `.vmem` and `.vmss` files together.

## Running the plugins on the capture

```text
vol -f <image> windows.pslist
vol -p plugins -f <image> windows.dotnet.Info
vol -p plugins -f <image> windows.dotnet.Xview
vol -p plugins -o recovered -f <image> windows.dotnet.Assemblies --no-file --dump
```

The first run needs an internet connection, because Volatility downloads the symbols for that Windows build from Microsoft.

**Expected result:** each of the three test processes shows one assembly without a file, and its `SHA256` equals the one that window printed. Match them by hash and not by name, because PowerShell 7 gives the compiled assembly a random name.
