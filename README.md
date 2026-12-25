# vol3-dotnet

.NET memory forensics for Volatility 3, on Windows and Linux memory images.

These plugins list every .NET assembly a process has loaded, point out the ones that no file on disk accounts for, recover those assemblies from memory, and describe what they can do. They were written for the 2026 Volatility Plugin Contest.

## Contents

1. [The problem](#the-problem)
2. [What the plugins do](#what-the-plugins-do)
3. [Installing and running](#installing-and-running)
4. [A worked example](#a-worked-example)
5. [Reading the output](#reading-the-output)
6. [How it works](#how-it-works)
7. [How it was tested](#how-it-was-tested)
8. [Limits](#limits)
9. [Volatility Plugin Contest 2026](#volatility-plugin-contest-2026)
10. [Repository layout](#repository-layout)
11. [Credit](#credit)
12. [License](#license)

## The problem

A .NET program is made of assemblies. An assembly is a DLL or EXE that holds the program's code, in an intermediate language, together with metadata that describes its types and methods. Normally the runtime opens each assembly from a file, and the operating system records which file backs that memory.

.NET also lets a program load an assembly from an array of bytes. `Assembly.Load(bytes)` is one line of PowerShell. Attackers use it because the payload never has to touch the disk: it arrives over the network, is decrypted in memory, and is loaded from there. The same technique is behind Cobalt Strike's `execute-assembly` and most C# loaders. Once the process exits, the payload is gone. A memory image may be the only place it still exists.

Finding it in that image is harder than it sounds, for three reasons.

**The host process is legitimate.** The payload runs inside `powershell.exe`, `dotnet`, or a normal business application. Nothing about the process itself is unusual.

**There is no injected native code to find.** The payload is intermediate language, which the runtime stores as data and compiles at run time, exactly as it does for every legitimate method in the process. The operating system's module list does not include it, because the OS loader never saw it. On the test images for this project, `linux.malware.malfind` returned no rows.

**Searching for .NET signatures gives too many hits.** Every assembly's metadata starts with the bytes `BSJB`, so an analyst can search for them. But every legitimate assembly has them too, and so do stale copies and fragments. One PowerShell process in the test image held 171 of these signatures. Exactly one belonged to an assembly that had been loaded from memory.

Volatility 2 had research plugins for .NET (see [Credit](#credit)). Volatility 3, as of version 2.28.2, ships no plugin that reads the .NET runtime, so an analyst working in Volatility 3 is left with string searches and manual carving.

## What the plugins do

Instead of searching memory for things that look like assemblies, the plugins ask the .NET runtime what it loaded, and then check that answer against the operating system.

There are four plugins. Each exists in a Windows and a Linux form, for example `windows.dotnet.Info` and `linux.dotnet.Info`.

| Plugin | Question it answers |
|---|---|
| `Info` | Which processes run .NET, which version, and how many of their assemblies have no file? |
| `Assemblies` | What is loaded in each process, where did it come from, and what is its hash? |
| `Xview` | Do the runtime, the loader, the image headers and the operating system agree with each other? |
| `Inspect` | What can a recovered assembly do? |

The intended order is the one in the table. `Info` tells you where to look. `Xview` tells you what is wrong. `Assemblies` gives you the file and its hash. `Inspect` tells you what the file does before you open it in a decompiler.

## Installing and running

You need Volatility 3. The plugins were tested with version 2.28.2. They are pure Python and need nothing beyond Volatility itself.

```bash
pip install volatility3
git clone https://github.com/Enoch208/vol3-dotnet
cd vol3-dotnet
```

Volatility loads extra plugins from any directory you pass with `-p`. Pass the `plugins` directory of this repository:

```bash
vol -p plugins -f memory.raw windows.dotnet.Info
vol -p plugins -f memory.raw windows.dotnet.Xview
vol -p plugins -f memory.raw windows.dotnet.Assemblies --no-file --dump
vol -p plugins -f memory.raw windows.dotnet.Inspect --pid 4812
```

For a Linux image, replace `windows` with `linux`.

Options:

| Option | Plugins | Effect |
|---|---|---|
| `--pid <pid> [<pid> ...]` | All | Only analyse these processes |
| `--no-file` | `Assemblies` | Only show assemblies without a file |
| `--dump` | `Assemblies` | Save each assembly without a file as `dotnet.<pid>.<base>.dll` |
| `--all` | `Xview` | Also show assemblies that have no finding |
| `--unreferenced` | `Xview` | Also list .NET images in private memory that were never loaded |

The [usage guide](docs/USAGE.md) goes further: symbol tables for Linux images, every option and column, saving results as CSV or JSON, checking a recovered assembly, and troubleshooting.

## A worked example

The test image for this project is a Linux VM running ten .NET processes. Five of them loaded a small, harmless assembly called `DemoPayload` in the ways an attacker would. The other five are clean. You can [download the image](https://github.com/Enoch208/vol3-dotnet/releases/tag/linux-sample-1) (168 MB), or build your own with one command as [`demo/linux`](demo/linux/README.md) describes. All output below is from the downloadable image.

**Step 1: `Info`.** Which processes run .NET, and where should we look?

```text
$ vol -p plugins -s sample/symbols -f sample/sample.elf linux.dotnet.Info
PID  Process  Runtime                                                             Version          Method                         Assemblies  No file
93   dotnet   /usr/lib/dotnet/shared/Microsoft.NETCore.App/10.0.16/libcoreclr.so  10.0.1626.57010  runtime list + loader records  11          1
102  dotnet   /usr/lib/dotnet/shared/Microsoft.NETCore.App/10.0.16/libcoreclr.so  10.0.1626.57010  runtime list + loader records  11          1
111  dotnet   /usr/lib/dotnet/shared/Microsoft.NETCore.App/10.0.16/libcoreclr.so  10.0.1626.57010  runtime list + loader records  11          1
120  dotnet   /usr/lib/dotnet/shared/Microsoft.NETCore.App/10.0.16/libcoreclr.so  10.0.1626.57010  runtime list + loader records  10          0
129  dotnet   /usr/lib/dotnet/shared/Microsoft.NETCore.App/8.0.34/libcoreclr.so   8.0.3426.52217   loader records                 11          1
138  dotnet   /usr/lib/dotnet/shared/Microsoft.NETCore.App/8.0.34/libcoreclr.so   8.0.3426.52217   loader records                 10          0
147  dotnet   /usr/lib/dotnet/shared/Microsoft.NETCore.App/10.0.16/libcoreclr.so  10.0.1626.57010  runtime list + loader records  95          0
172  dotnet   /usr/lib/dotnet/shared/Microsoft.NETCore.App/8.0.34/libcoreclr.so   8.0.3426.52217   loader records                 91          0
197  pwsh     /opt/pwsh75/libcoreclr.so                                           9.0.2226.52218   loader records                 60          1
217  pwsh     /opt/pwsh74/libcoreclr.so                                           8.0.3326.52219   loader records                 56          0
```

Ten processes run .NET, on four runtime versions. Five of them have a `1` in the `No file` column. Those five are exactly the ones that loaded `DemoPayload`.

**Step 2: `Xview`.** What is wrong with them?

```text
$ vol -p plugins -s sample/symbols -f sample/sample.elf linux.dotnet.Xview
PID  Process  Base            Name         Runtime list  Loader record  Headers  Mapped file  Finding
93   dotnet   0x77786d241000  DemoPayload  True          True           ok       False        loaded from memory
102  dotnet   0x7545d97cf000  DemoPayload  True          True           ok       False        loaded from memory
111  dotnet   0x70a398c0a000  DemoPayload  True          True           ok       False        file deleted from disk
129  dotnet   0x794907a15000  DemoPayload  n/a           True           ok       False        loaded from memory
147  dotnet   0x0             -            True          False          -        False        generated at run time
197  pwsh     0x7e2cb58e3000  DemoPayload  n/a           True           ok       False        loaded from memory
```

Read the first row from left to right. Process 93 has an assembly called `DemoPayload` at the address in `Base`. The runtime's own list includes it, and the loader has a record of it, so it really was loaded and is not a stray copy of some bytes. Its headers are intact. But `Mapped file` is `False`: the operating system has no file behind that memory. The finding is that it was loaded from memory.

Process 111 is a different case. It loaded the assembly from a file, and the file was then deleted.

Processes 129 and 197 run .NET 8 and .NET 9, where the runtime's list cannot be read, so that column says `n/a`. The loader's record alone is enough to find the assembly.

Process 147 is a clean web app. Its one row is code the app generated for itself at run time, which is normal. The other four clean processes print nothing, because `Xview` only shows assemblies that have a finding.

**Step 3: `Assemblies`.** Get the files and their hashes.

```text
$ vol -p plugins -s sample/symbols -o recovered -f sample/sample.elf linux.dotnet.Assemblies --no-file --dump
PID  Process  Base            Size  Kind          Name         Version  MVID                                  Path              Missing  SHA256                                                            File output
93   dotnet   0x77786d241000  4096  Memory-only   DemoPayload  1.2.3.0  aed54f99-490e-4305-a054-7761cba2e6e3  -                 0        05591692b24016d8281256efb7c7bd45dc7771729b0d41317895d010e828b058  dotnet.93.0x77786d241000.dll
102  dotnet   0x7545d97cf000  4096  Memory-only   DemoPayload  1.2.3.0  aed54f99-490e-4305-a054-7761cba2e6e3  -                 0        05591692b24016d8281256efb7c7bd45dc7771729b0d41317895d010e828b058  dotnet.102.0x7545d97cf000.dll
111  dotnet   0x70a398c0a000  4096  Deleted file  DemoPayload  1.2.3.0  aed54f99-490e-4305-a054-7761cba2e6e3  /tmp/Dropped.dll  0        05591692b24016d8281256efb7c7bd45dc7771729b0d41317895d010e828b058  dotnet.111.0x70a398c0a000.dll
129  dotnet   0x794907a15000  4096  Memory-only   DemoPayload  1.2.3.0  70596c48-bd7d-4c6c-a9ad-39e31e31a7de  -                 0        e44dac3fc586872683f3200e9001f7836092ff4c2288ef6fe60f0d0823e8fa28  dotnet.129.0x794907a15000.dll
197  pwsh     0x7e2cb58e3000  4096  Memory-only   DemoPayload  1.2.3.0  70596c48-bd7d-4c6c-a9ad-39e31e31a7de  -                 0        e44dac3fc586872683f3200e9001f7836092ff4c2288ef6fe60f0d0823e8fa28  dotnet.197.0x7e2cb58e3000.dll
```

Five assemblies are written to the `recovered` directory. `Missing` is `0` for all of them, so each one is complete.

There are two different hashes because the guest holds two builds of `DemoPayload`, one for .NET 10 and one for .NET 8. The `MVID` column tells the builds apart in the same way. Each hash is identical to the one the process itself printed for the original file before the capture, so the recovered files are exact copies.

For process 111 the `Path` column also shows where the deleted file had been: `/tmp/Dropped.dll`.

**Step 4: `Inspect`.** What can the assembly do?

```text
$ vol -p plugins -s sample/symbols -f sample/sample.elf linux.dotnet.Inspect --pid 93
PID  Process  Base            Assembly     Category       Value
93   dotnet   0x77786d241000  DemoPayload  Indicator      https://c2.example.invalid/tasks
93   dotnet   0x77786d241000  DemoPayload  Native import  kernel32.dll!GetTickCount64
93   dotnet   0x77786d241000  DemoPayload  Native import  user32.dll!MessageBoxW
93   dotnet   0x77786d241000  DemoPayload  Network        System.Net.Http.HttpClient..ctor
93   dotnet   0x77786d241000  DemoPayload  Method         Demo.Payload::GetTickCount64
93   dotnet   0x77786d241000  DemoPayload  Method         Demo.Payload::MessageBoxW
93   dotnet   0x77786d241000  DemoPayload  Method         Demo.Payload::Run
93   dotnet   0x77786d241000  DemoPayload  Method         Demo.Payload::Client
93   dotnet   0x77786d241000  DemoPayload  String         ran:https://c2.example.invalid/tasks
```

So before opening a decompiler, the analyst already knows the assembly holds a URL, declares functions from two native Windows libraries, and creates an HTTP client. `DemoPayload` is harmless: it declares these things so that tools have something to find, and never uses them. Its source is in [`demo/linux/apps/payload`](demo/linux/apps/payload/Payload.cs).

On the same image, `linux.malware.malfind` prints no rows.

## Reading the output

Every plugin starts each row with the process ID and process name.

### Info

One row per .NET process.

| Column | Meaning |
|---|---|
| `Runtime` | Path of the runtime module the process loaded, such as `coreclr.dll` or `libcoreclr.so` |
| `Version` | Runtime version, read from the runtime module in memory |
| `Method` | `runtime list + loader records` when both sources are available, otherwise `loader records` |
| `Assemblies` | Number of assemblies found |
| `No file` | Number of those that no file accounts for. Start with the processes where this is not zero |

### Assemblies

One row per assembly.

| Column | Meaning |
|---|---|
| `Base`, `Size` | Where the assembly's image sits in the process, and how large it is |
| `Kind` | `File`, `Deleted file`, `Memory-only`, `Private copy` or `Dynamic`. Explained under [Findings](#findings) |
| `Name`, `Version`, `MVID` | Read from the assembly's own metadata. The MVID is a GUID the compiler gives each build, so it identifies a build even if the file is renamed |
| `Path` | The path the runtime or the operating system reports, if any. `(name not in memory)` means a file is mapped there but its name was paged out |
| `Missing` | Bytes that were not in the memory image, usually because they were paged out. If this is not zero, the hash will not match the original file |
| `SHA256` | Hash of the recovered assembly |
| `File output` | Name of the saved file when `--dump` is used |

Only assemblies without a file are read and hashed. Assemblies backed by a file show `-` in the metadata and hash columns, because the file itself is the better source for those.

### Xview

One row per assembly that has a finding, or every assembly with `--all`.

| Column | Meaning |
|---|---|
| `Runtime list` | Whether the runtime's list of loaded assemblies includes it. `n/a` when that list cannot be read for this runtime version |
| `Loader record` | Whether the loader has a record of the image |
| `Headers` | `ok`, `wiped` when the headers were overwritten, or `partial` when some of the image is missing from the memory image. `-` for assemblies backed by a file, which are not read |
| `Mapped file` | Whether the operating system has a file behind that memory |
| `Finding` | The conclusion drawn from the other columns |

### Findings

| Finding | Meaning |
|---|---|
| `loaded from memory` | Loaded with no path and no file |
| `file deleted from disk` | Loaded from a file that has since been removed. Reported on Linux images, where the kernel marks the mapping as deleted |
| `path given but not mapped from it` | The runtime reports a path, but the memory is not mapped from that file |
| `MZ/PE/metadata wiped` | The assembly is loaded, but some of its headers have been overwritten. The finding names which ones |
| `not in runtime list` | The loader has a record that the runtime's list lacks. The assembly may have been unlinked from the list, unloaded, or opened only for inspection |
| `generated at run time` | Code the program created itself. This is common in clean software, for example compiled regular expressions |
| `copy in memory, never loaded` | A valid .NET image in private memory that the loader has no record of. Shown only with `--unreferenced` |

These are leads, not verdicts. Some legitimate software loads plugins from memory, and the plugins assign no score.

### Inspect

One row per fact about an assembly without a file. The `Category` column is one of:

| Category | Meaning |
|---|---|
| `Indicator` | A URL or IP address found in the assembly's strings |
| `Native import` | A native function the assembly declares, as `library!function` |
| `Network`, `Process`, `Code loading`, `Cryptography`, `Native memory`, `Registry`, `PowerShell` | A .NET API the assembly refers to, grouped by what it is used for |
| `Method` | A method the assembly defines |
| `String` | A string constant from the assembly's code |
| `Error` | The assembly's metadata could not be read |

## How it works

The analysis has six steps. The first is specific to the operating system. The rest are shared, so Windows and Linux images go through the same code.

### Step 1: find the .NET processes

For each process, the plugin reads the list of memory regions that the operating system keeps: VADs on Windows, VMAs on Linux. A process is treated as a .NET process when one of its regions is mapped from a runtime module: `coreclr.dll` or `libcoreclr.so` for modern .NET, `clr.dll` or `mscorwks.dll` for .NET Framework.

Windows often pages out the name of a mapped file while the mapping itself stays in memory. A missing name does not mean a missing file, so the plugin asks the kernel whether a file object is attached to the region. If one is, the region counts as backed by a file, and the name is taken from the process's module list when it is there.

The address of that module also gives the pointer size. A 64-bit process loads its runtime above 4 GiB and a 32-bit process cannot, so 32-bit processes on a 64-bit system are handled without extra information.

### Step 2: ask the runtime what it loaded

Since .NET 9, the runtime carries a description of its own internal structures, called the data contract descriptor. Microsoft added it for their debuggers. It starts with the marker `DNCCDAC`, and holds a JSON document that names each internal type and gives the offset of each field, plus a table of pointers to the runtime's global variables.

The plugin finds this descriptor inside the runtime module in the memory image and reads the offsets from it. It then follows the same path a debugger would: from the application domain, to its list of assemblies, to each assembly's module, to the image the module was loaded from, and finally to that image's base address, size and flags.

Because the offsets come from the memory image itself, the plugin contains no hard-coded offsets and needs no symbol files for the runtime. In .NET 10 the descriptor covers everything needed for this walk. Where it does not, the plugin skips this step and says so in the `Method` column of `Info`.

The code is in [`contract.py`](plugins/dotnet/contract.py) and [`runtime.py`](plugins/dotnet/runtime.py).

### Step 3: find the loader's records

The second source does not depend on the runtime version. For every image the runtime opens, its loader keeps a small record with this layout:

```text
vtable*   base*   size (4 bytes)   flags (4 bytes)   NT headers*   CLI header*

* = pointer-sized
```

`base` and `size` say where the image is. The last two fields point at two headers inside the image. The first field points back into the runtime module.

The useful property of this record is that its fields check each other. The plugin scans the process's writable private memory for candidates, and keeps one only if all of these hold:

- the first pointer lands inside the runtime module,
- the size is plausible and the flags are small,
- the NT headers pointer falls within the first page of the image that `base` names,
- the CLI header pointer comes after the NT headers pointer, close to the same base,
- the memory the record describes is actually mapped in the process.

On the test images, every candidate that passed all five tests was a real image. The scan therefore needs no symbols and no version-specific offsets. It also keeps working after an attacker wipes the image's headers, because the record lives in the runtime's memory and not in the image.

This second source is what makes .NET 8 and 9 precise, where the runtime's list cannot be read. The code is in [`loader.py`](plugins/dotnet/loader.py).

### Step 4: merge the two sources

Both sources identify an assembly by its base address, so the plugin merges them on that. When both sources are available, an assembly normally appears in both. A loader record with no entry in the runtime's list is itself a finding, reported as `not in runtime list`.

Assemblies that have no image at all, because the program generated them at run time, are kept as `Dynamic`.

### Step 5: compare with the operating system

For each base address, the plugin looks up the memory region from step 1 and asks whether a file backs it. That gives the `Kind`:

| Kind | Condition |
|---|---|
| `File` | The region is mapped from a file that still exists |
| `Deleted file` | The region is mapped from a file that has been deleted |
| `Memory-only` | No file backs the region, and the runtime reports no path |
| `Private copy` | The runtime reports a path, but the region is not mapped from it |
| `Dynamic` | The assembly has no image |

Everything except `File` and `Dynamic` counts as an assembly without a file. The code is in [`analysis.py`](plugins/dotnet/analysis.py).

### Step 6: recover and describe the assembly

For an assembly without a file, the plugin reads the image out of memory. An image can be held in two layouts: as a plain copy of the file, or with its sections spread out at their run-time addresses. In the second case the plugin puts the sections back where they sit in the file. That is why the SHA256 of a recovered assembly matches the hash of the original file, and can be searched for in threat intelligence sources.

If the headers have been wiped, the base and size still come from the loader record. The plugin then finds the metadata by its `BSJB` signature, or, if that was wiped too, by the runtime version string that always follows it. This is enough to recover the assembly's name, imports, methods and strings.

The metadata reader follows the ECMA-335 standard and is written to tolerate damage. The unit tests flip bytes and truncate the metadata throughout, and the reader either reads what it can or reports that the metadata could not be read. It never stops the plugin. The code is in [`image.py`](plugins/dotnet/image.py), [`metadata.py`](plugins/dotnet/metadata.py) and [`capabilities.py`](plugins/dotnet/capabilities.py).

## How it was tested

Full results and method are in [docs/VALIDATION.md](docs/VALIDATION.md). This is a summary.

**Against ground truth.** A Linux VM ran ten .NET processes on .NET 8, 9 and 10: console apps, web apps and PowerShell, some clean and some with `DemoPayload` loaded from bytes or from a file that was then deleted. Just before the memory capture, each process printed the list of assemblies that .NET itself reported. The plugin output was compared with those lists.

| Measure | Result |
|---|---|
| Assemblies backed by a file | 350 of 350 found |
| Assemblies without a file | 5 of 5 found, each with a SHA256 matching the original |
| False alarms in the clean processes | None |
| `linux.malware.malfind` on the same image | No rows |

**Against tampering.** A copy of the image was edited the way an attacker with code in the process might edit memory. All three changes were reported.

| Change made to the image | Result |
|---|---|
| PE headers zeroed | Reported as `MZ/PE wiped`. Name, imports and strings still recovered |
| PE headers and metadata signature zeroed | Reported as `MZ/PE/metadata wiped`. Name, imports and strings still recovered |
| Entry removed from the runtime's list | Reported as `not in runtime list` |

**Against a signature search.** In three processes that each held one assembly without a file, a search for `BSJB` returned 26, 28 and 171 hits. The plugin reported one assembly in each.

**Windows runtimes.** Microsoft's Windows builds of .NET 10 (64-bit and 32-bit) and .NET 8 (32-bit) were run under Wine and read from the live process. The assembly loaded from bytes was found each time, with a matching hash. This tests the runtime structures on Windows builds.

**On a real Windows 11 PC.** The RAM of a PC in everyday use (build 26100) was captured with WinPmem while three PowerShell processes each held one assembly loaded from bytes.

| Process | Runtime | Without a file | Hash |
|---|---|---|---|
| Windows PowerShell, 64-bit | .NET Framework 4.8 | 1 of 1 | Match |
| Windows PowerShell, 32-bit | .NET Framework 4.8 | 1 of 1 | Match |
| PowerShell 7.6 | .NET 10.0.16 | 1 of 1 | Match |

The first run also showed a fault that no test image had: 234 ordinary Windows assemblies across the PC were reported as `loaded from memory`, because their file names had been paged out. After the fix described in step 1, `Xview` reported 10 of the 820 assemblies in 24 .NET processes: the three planted ones, and seven in one third-party service that do have no file behind them. The capture holds personal data, so it is not published.

**Reproduced from scratch.** The Linux image is [published as a release](https://github.com/Enoch208/vol3-dotnet/releases/tag/linux-sample-1), with its symbol table, ground truth and checksums. It can also be rebuilt with one command, `sh demo/linux/build.sh sample`. On 25 December 2026 it was rebuilt that way from scratch, on macOS with QEMU emulating the guest. The ground-truth comparison, the three tampering cases and the `malfind` comparison all gave the same results as above.

**What has not been tested.** On Windows images, .NET 8 and 9, the tampering cases and the runtime's own list have not been tested. In the Windows capture the page that leads to that list was paged out, so the .NET 10 result there comes from loader records alone.

| Runtime | Linux image | Windows runtime under Wine | Windows image |
|---|---|---|---|
| .NET 10 | Pass | Pass, 64-bit and 32-bit | Pass, 64-bit, loader records only |
| .NET 9 | Pass | Not tested | Not tested yet |
| .NET 8 | Pass | Pass, 32-bit | Not tested yet |
| .NET Framework 4.8 | n/a | n/a | Pass, 64-bit and 32-bit |

### Running the tests yourself

The unit tests need no memory image. They build a fake process around the `DemoPayload` fixture and check record finding, 32-bit and 64-bit layouts, deleted files, paged-out file names, wiped headers, missing pages, the capability summary, and tolerance of corrupt metadata.

```bash
pip install volatility3 pytest
pytest
```

Three more scripts work on real data:

| Script | Purpose |
|---|---|
| [`tests/validate.py`](tests/validate.py) | Compares `linux.dotnet.Assemblies` output with the list each demo process printed |
| [`tests/tamper.py`](tests/tamper.py) | Makes the three edits above to a copy of an image |
| [`tests/live.py`](tests/live.py) | Runs the engine on a live Linux or Wine process, for checking a new .NET version quickly |

To build a memory sample:

- **Linux:** download the [published sample](https://github.com/Enoch208/vol3-dotnet/releases/tag/linux-sample-1), or build your own: `sh demo/linux/build.sh sample` builds the guest, boots it under QEMU, saves the RAM and makes the kernel symbol table. It needs only Docker. [`demo/linux/README.md`](demo/linux/README.md) explains what it does and shows the expected output.
- **Windows:** [`demo/windows/README.md`](demo/windows/README.md) gives the steps for a PC or a VM, covering .NET Framework in 64-bit and 32-bit, and .NET 10.

## Limits

- Single-file apps that build the runtime into their own executable are not detected yet, because step 1 looks for a separate runtime module.
- Memory that was paged out cannot be recovered. The `Missing` column gives the number of absent bytes, and the hash will not match the original.
- An attacker with code in the process can forge or destroy loader records, as with any structure held in the process's own memory.
- `not in runtime list` needs the runtime's list, so it is only available on .NET 10, and only when the pages that hold the list are in the image.
- `file deleted from disk` is reported on Linux images only.
- The kernel in the image must be 64-bit Intel.

## Volatility Plugin Contest 2026

### Motivation

Loading .NET code from memory is a common way to run a payload on Windows without writing a file, and with modern .NET the same technique works on Linux. In those cases memory is the only evidence of the payload, and memory forensics is the only way to get it back.

Volatility 3 has no plugin for this today. An analyst can see that a process runs .NET, but cannot ask what it loaded. The practical fallback is a signature search, which the numbers above show to be mostly noise, followed by manual carving that fails as soon as the headers are wiped.

This project gives Volatility 3 that missing ability: a direct answer to "which assemblies in this image were loaded without a file, and what are they?"

### What it adds to Volatility 3

- A list of loaded .NET assemblies per process, on Windows and Linux images, for 64-bit and 32-bit processes.
- A precise answer about which of them have no file, with no false alarms on the clean test processes.
- Recovery of those assemblies in their original file layout, with a hash that matched the original in every test.
- Detection that survives wiped headers and unlinking from the runtime's list, because it rests on two independent sources.
- A summary of what a recovered assembly can do, taken from its metadata.
- No hard-coded offsets and no runtime symbol files. The offsets come from the memory image, and the loader records validate themselves.

### Against the judging criteria

The contest judges entries on creativity, usefulness, effort, completeness, submission date and clarity of documentation.

| Criterion | What this entry offers |
|---|---|
| Creativity | Two sources that need no per-version offset tables: the runtime's own data contract descriptor, and loader records found by letting their fields validate each other. Comparing them with the operating system's view turns a noisy search into a cross-view |
| Usefulness | It answers a question that Volatility 3 could not answer: what did this .NET process load that is not on disk? The output is something an analyst can act on: a hash, a file to decompile, and a list of indicators |
| Effort | A shared analysis engine, a tolerant ECMA-335 metadata reader, Windows and Linux front ends, and a test image built for the purpose with recorded ground truth |
| Completeness | Four plugins on two operating systems, 32-bit and 64-bit, unit tests, validation against ground truth, tampering tests, a run on a real Windows 11 PC, and documented limits |
| Clarity of documentation | This README explains the problem, the output and the method. [docs/USAGE.md](docs/USAGE.md) is the reference for running the plugins, [docs/VALIDATION.md](docs/VALIDATION.md) gives the evidence, and [`demo`](demo) lets anyone reproduce it |

### What the entry contains

| Contest requirement | Where it is |
|---|---|
| Source code | [`plugins`](plugins), with tests in [`tests`](tests) |
| Description of how it is used | [docs/USAGE.md](docs/USAGE.md), with a summary in [Installing and running](#installing-and-running), [A worked example](#a-worked-example) and [Reading the output](#reading-the-output) |
| Memory sample | The [Linux sample release](https://github.com/Enoch208/vol3-dotnet/releases/tag/linux-sample-1): the image, its symbol table, its ground truth and checksums. [`demo/linux/build.sh`](demo/linux/README.md) rebuilds it with one command |
| Write-up on motivation | This section |

## Repository layout

```text
plugins/
  dotnet/              Shared engine, independent of the operating system
    process.py           Memory regions and typed reads for one process
    contract.py          Reads the .NET data contract descriptor
    runtime.py           Walks the runtime's list of assemblies
    loader.py            Finds the loader's records
    analysis.py          Merges both sources with the OS view and words the finding
    image.py             Reads one image, including images with wiped headers
    metadata.py          Tolerant ECMA-335 metadata reader
    capabilities.py      Summarises what an assembly can do
    views.py             The four plugins, written once
  linux/dotnet.py      Linux front end: process list and VMAs
  windows/dotnet.py    Windows front end: process list and VADs
tests/                 Unit tests, validation, tampering and live-process tools
demo/                  Everything needed to rebuild the memory samples
docs/USAGE.md          Usage guide, troubleshooting and references
docs/VALIDATION.md     Results and method
```

To understand the core idea, read `loader.py`, `runtime.py` and `analysis.py` in that order. Together they are under 400 lines.

## Credit

Manna, Case, Ali-Gombe and Richard, [Memory analysis of .NET and .Net Core applications](https://dfrws.org/wp-content/uploads/2022/07/2022_usa_paper-memory_analysis_of_net_and_net_core_applications.pdf) (DFRWS USA 2022), built .NET plugins for Volatility 2 and inspired this work.

## License

Released under the [Volatility Software License 1.0](LICENSE.txt), the same license as Volatility 3. You may use, share and build on this software for free. If you share changes or software built with it, you must publish their source under the same license.
