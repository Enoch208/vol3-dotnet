# Usage guide

This guide covers setting up, running each plugin, saving results, checking a recovered assembly, and what to do when something goes wrong. For what the plugins are and how they work, start with the [README](../README.md).

## Contents

1. [Setup](#setup)
2. [The order to run things in](#the-order-to-run-things-in)
3. [Info](#info)
4. [Xview](#xview)
5. [Assemblies](#assemblies)
6. [Inspect](#inspect)
7. [Saving results](#saving-results)
8. [Checking a recovered assembly](#checking-a-recovered-assembly)
9. [Troubleshooting](#troubleshooting)
10. [References](#references)

## Setup

Install Volatility 3 and get this repository:

```bash
pip install volatility3
git clone https://github.com/Enoch208/vol3-dotnet
cd vol3-dotnet
```

Check that Volatility can see the plugins. This should print eight names, four starting with `linux.dotnet` and four with `windows.dotnet`:

```bash
vol -p plugins --help | grep dotnet
```

Every command has the same shape. Volatility's own options come before the plugin name, and the plugin's options come after it:

```text
vol -p plugins -f <image> [volatility options] <plugin> [plugin options]
```

| Volatility option | Meaning |
|---|---|
| `-p plugins` | Load the plugins from this repository. The path must be the `plugins` directory itself |
| `-f <image>` | The memory image to analyse |
| `-s <directory>` | An extra directory of symbol tables. Needed for most Linux images |
| `-r <format>` | Output format: `quick` (default), `pretty`, `csv`, `json` or `jsonl` |
| `-o <directory>` | Where files saved with `--dump` are written |
| `-q` | Hide the progress bar |

### Symbols

Volatility needs a description of the kernel in the image before it can list processes. This is a Volatility requirement and not specific to these plugins.

**Windows images.** Volatility downloads the symbols it needs from Microsoft the first time it sees a kernel build, so the first run needs an internet connection.

**Linux images.** You need a symbol table that matches the exact kernel build in the image. Make one from that kernel's debug `vmlinux` with [dwarf2json](https://github.com/volatilityfoundation/dwarf2json), put it in a directory, and pass that directory with `-s`:

```bash
dwarf2json linux --elf vmlinux > symbols/linux-6.8.0-31-generic.json
```

```bash
vol -p plugins -s symbols -f sample.elf linux.dotnet.Info
```

Volatility also reads compressed tables, so a `.json.xz` file works as well. If `linux.pslist` works on your image, these plugins have what they need.

### A sample to practise on

If you have no image to hand, download the project's [Linux sample](https://github.com/Enoch208/vol3-dotnet/releases/tag/linux-sample-1) (168 MB). It holds ten .NET processes, five of which hold a hidden assembly, and the examples in this guide come from it. [demo/linux/README.md](../demo/linux/README.md) has the download commands, and a one-command build if you would rather make your own.

## The order to run things in

1. **`Info`** to see which processes run .NET and which of them hold assemblies without a file.
2. **`Xview`** to see what is wrong with those assemblies.
3. **`Assemblies --no-file --dump`** to save them and get their hashes.
4. **`Inspect`** to see what they can do before opening a decompiler.

Add `--pid` to any of them once you know which process you care about. It makes the run much faster on a busy image.

## Info

Lists the processes that run .NET.

```bash
vol -p plugins -f memory.raw windows.dotnet.Info
```

| Option | Effect |
|---|---|
| `--pid <pid> [<pid> ...]` | Only analyse these processes |

| Column | Meaning |
|---|---|
| `PID`, `Process` | The process |
| `Runtime` | Path of the .NET runtime module the process loaded |
| `Version` | Runtime version, read from that module in memory. `-` when that page was paged out |
| `Method` | `runtime list + loader records`, or `loader records` alone |
| `Assemblies` | Number of assemblies found |
| `No file` | Number of those that no file accounts for |

**What to look for.** Any process where `No file` is not zero. A process that should not be running .NET at all is also worth a look.

Example, from the Linux test image:

```text
PID  Process  Runtime                                                             Version          Method                         Assemblies  No file
93   dotnet   /usr/lib/dotnet/shared/Microsoft.NETCore.App/10.0.16/libcoreclr.so  10.0.1626.57010  runtime list + loader records  11          1
120  dotnet   /usr/lib/dotnet/shared/Microsoft.NETCore.App/10.0.16/libcoreclr.so  10.0.1626.57010  runtime list + loader records  10          0
129  dotnet   /usr/lib/dotnet/shared/Microsoft.NETCore.App/8.0.34/libcoreclr.so   8.0.3426.52217   loader records                 11          1
197  pwsh     /opt/pwsh75/libcoreclr.so                                           9.0.2226.52218   loader records                 60          1
217  pwsh     /opt/pwsh74/libcoreclr.so                                           8.0.3326.52219   loader records                 56          0
```

These are five of the image's ten rows. Processes 93, 129 and 197 each hold one assembly without a file. Processes 120 and 217 are clean.

**About `Method`.** On .NET 10 the plugin can read the runtime's own list of assemblies as well as the loader's records, which lets `Xview` report assemblies that were unlinked from that list. On earlier versions it uses the loader's records alone. Both methods find assemblies loaded from memory.

## Xview

Compares four views of each assembly: the runtime's list, the loader's records, the image's own headers, and the operating system's record of mapped files.

```bash
vol -p plugins -f memory.raw windows.dotnet.Xview
```

| Option | Effect |
|---|---|
| `--pid <pid> [<pid> ...]` | Only analyse these processes |
| `--all` | Also show assemblies that have no finding |
| `--unreferenced` | Also list valid .NET images in private memory that the loader has no record of |

| Column | Meaning |
|---|---|
| `Base` | Address of the assembly's image in the process |
| `Name` | Assembly name, from its metadata when it was read, otherwise from its path |
| `Runtime list` | `True` or `False`. `n/a` when the runtime's list cannot be read for this version |
| `Loader record` | `True` when the loader has a record of the image |
| `Headers` | `ok`, `wiped`, `partial` when part of the image is missing from the memory image, or `-` for assemblies backed by a file |
| `Mapped file` | `True` when the operating system has a file behind that memory |
| `Finding` | See the table below |

Example, from the Linux test image:

```text
PID  Process  Base            Name         Runtime list  Loader record  Headers  Mapped file  Finding
93   dotnet   0x77786d241000  DemoPayload  True          True           ok       False        loaded from memory
102  dotnet   0x7545d97cf000  DemoPayload  True          True           ok       False        loaded from memory
111  dotnet   0x70a398c0a000  DemoPayload  True          True           ok       False        file deleted from disk
129  dotnet   0x794907a15000  DemoPayload  n/a           True           ok       False        loaded from memory
147  dotnet   0x0             -            True          False          -        False        generated at run time
197  pwsh     0x7e2cb58e3000  DemoPayload  n/a           True           ok       False        loaded from memory
```

Three of those processes after an attacker-style edit of the image, made with [`tests/tamper.py`](../tests/tamper.py):

```text
PID  Process  Base            Name         Runtime list  Loader record  Headers  Mapped file  Finding
93   dotnet   0x77786d241000  DemoPayload  True          True           wiped    False        MZ/PE wiped, loaded from memory
102  dotnet   0x7545d97cf000  DemoPayload  False         True           ok       False        not in runtime list, loaded from memory
129  dotnet   0x794907a15000  DemoPayload  n/a           True           wiped    False        MZ/PE/metadata wiped, loaded from memory
```

| Finding | Meaning | What to do next |
|---|---|---|
| `loaded from memory` | Loaded with no path and no file | Dump it and inspect it. This is the main lead |
| `file deleted from disk` | Loaded from a file that has since been removed. Linux images only | Dump it. The path tells you where it was dropped |
| `path given but not mapped from it` | The runtime reports a path, but the memory is not mapped from that file | Dump it and compare its hash with the file at that path |
| `MZ/PE/metadata wiped` | Some headers were overwritten after loading. The finding names which | Treat as deliberate hiding. `Inspect` still works |
| `not in runtime list` | The loader has a record that the runtime's list lacks | Check whether the assembly was unloaded, or unlinked on purpose |
| `generated at run time` | Code the program built itself | Usually normal. Compiled regular expressions and serializers do this |
| `copy in memory, never loaded` | A valid .NET image that was never loaded. Only with `--unreferenced` | May be a staged payload, or a file the program simply read |

A finding can combine several of these, separated by commas.

**About `--unreferenced`.** This is the only mode that searches memory for images directly, so it is the only one that can show a payload that was downloaded but not yet loaded. It also finds harmless things, such as an assembly a program read into a buffer to inspect.

Example. Process 120 in the test image reads the payload's bytes from disk but never loads them:

```text
$ vol -p plugins -s sample/symbols -f sample/sample.elf linux.dotnet.Xview --unreferenced --pid 120
PID  Process  Base            Name  Runtime list  Loader record  Headers  Mapped file  Finding
120  dotnet   0x760cd2009730  -     False         False          ok       False        copy in memory, never loaded
```

## Assemblies

Lists the assemblies in each process and recovers the ones without a file.

```bash
vol -p plugins -o recovered -f memory.raw windows.dotnet.Assemblies --no-file --dump
```

| Option | Effect |
|---|---|
| `--pid <pid> [<pid> ...]` | Only analyse these processes |
| `--no-file` | Only show assemblies without a file |
| `--dump` | Save each assembly without a file |

| Column | Meaning |
|---|---|
| `Base`, `Size` | Address and size of the image |
| `Kind` | `File`, `Deleted file`, `Memory-only`, `Private copy` or `Dynamic` |
| `Name`, `Version` | From the assembly's metadata |
| `MVID` | A GUID the compiler gives each build. It stays the same if the file is renamed, so it links copies of one build across machines |
| `Path` | The path the runtime or the operating system reports, or `-`. `(name not in memory)` means a file is mapped there but its name was paged out |
| `Missing` | Bytes that were absent from the memory image |
| `SHA256` | Hash of the recovered assembly |
| `File output` | Name of the saved file, or `Disabled` without `--dump` |

Example, from the Linux test image. The table is wide, so scroll sideways:

```text
PID  Process  Base            Size  Kind          Name         Version  MVID                                  Path              Missing  SHA256                                                            File output
93   dotnet   0x77786d241000  4096  Memory-only   DemoPayload  1.2.3.0  aed54f99-490e-4305-a054-7761cba2e6e3  -                 0        05591692b24016d8281256efb7c7bd45dc7771729b0d41317895d010e828b058  dotnet.93.0x77786d241000.dll
111  dotnet   0x70a398c0a000  4096  Deleted file  DemoPayload  1.2.3.0  aed54f99-490e-4305-a054-7761cba2e6e3  /tmp/Dropped.dll  0        05591692b24016d8281256efb7c7bd45dc7771729b0d41317895d010e828b058  dotnet.111.0x70a398c0a000.dll
129  dotnet   0x794907a15000  4096  Memory-only   DemoPayload  1.2.3.0  70596c48-bd7d-4c6c-a9ad-39e31e31a7de  -                 0        e44dac3fc586872683f3200e9001f7836092ff4c2288ef6fe60f0d0823e8fa28  dotnet.129.0x794907a15000.dll
```

These are three of the image's five rows.

Saved files are named `dotnet.<pid>.<base>.dll`, for example `dotnet.93.0x77786d241000.dll`. They go to the directory given with `-o`, or the current directory.

Only assemblies without a file are read and hashed. For an assembly with `Kind` of `File`, the metadata and hash columns show `-`. Take that assembly from the disk image using its `Path`.

Without `--no-file` this plugin is also a plain inventory of what a process loaded, which is useful when the question is "was this library in use?" and not "is something hidden?".

## Inspect

Summarises what each assembly without a file can do, using only its metadata. Nothing is executed.

```bash
vol -p plugins -f memory.raw windows.dotnet.Inspect --pid 4812
```

| Option | Effect |
|---|---|
| `--pid <pid> [<pid> ...]` | Only analyse these processes |

Each row gives the assembly's base and name, a `Category`, and a `Value`. Rows come in this order:

| Category | Value |
|---|---|
| `Indicator` | A URL (`http`, `https`, `ftp`, `ws`, `wss`, `tcp`) or an IP address, with port if present, found in the assembly's strings |
| `Native import` | A native function the assembly declares, written `library!function` |
| `Network` | A reference to `System.Net` |
| `Process` | A reference to `System.Diagnostics.Process` or `ProcessStartInfo` |
| `Code loading` | A reference to `Assembly.Load`, `System.Runtime.Loader`, `System.Reflection.Emit`, `Activator` or `MethodBase.Invoke` |
| `Cryptography` | A reference to `System.Security.Cryptography` |
| `Native memory` | A reference to `System.Runtime.InteropServices.Marshal` |
| `Registry` | A reference to `Microsoft.Win32.Registry` |
| `PowerShell` | A reference to `System.Management.Automation` |
| `Method` | A method the assembly defines, written `Type::Method` |
| `String` | A string constant from the assembly's code |
| `Error` | The metadata could not be read |

Example, for the harmless demo assembly in the Linux test image:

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

These rows are facts about the assembly and not a verdict. A reference to `System.Net` means the code can use the network, not that it did.

## Saving results

Volatility can write any plugin's output as CSV or JSON:

```bash
vol -q -r csv -p plugins -f memory.raw windows.dotnet.Assemblies > assemblies.csv
```

```bash
vol -q -r json -p plugins -f memory.raw windows.dotnet.Xview --all > xview.json
```

In JSON, each row is an object keyed by the column names above, so `SHA256`, `Kind` and `Finding` can be read directly by a script. [`tests/validate.py`](../tests/validate.py) is a short example of doing that.

## Checking a recovered assembly

1. **Confirm the file.** The hash of the saved file should equal the `SHA256` column:

   ```bash
   shasum -a 256 recovered/dotnet.93.0x77786d241000.dll
   ```

2. **Check `Missing`.** If it is zero, the file is byte-for-byte what was loaded, and its hash will match the original wherever that still exists. If it is not zero, some pages were not in the image. The file may still open, but the hash is of an incomplete copy.

3. **Search the hash and the MVID** in your own case data and in threat intelligence sources.

4. **Open it in a .NET decompiler** such as ILSpy or dnSpy. Treat it as you would any malware sample: work in an isolated analysis machine and do not run it.

## Troubleshooting

**The plugins are not listed, or Volatility says the plugin name is unknown.**
`-p` must point at the `plugins` directory, not at the repository root, and a relative path is taken from the directory you are in. To load more than one plugin directory, separate them with a semicolon inside quotes.

**A plugin prints a header and no rows.**
No process has a .NET runtime module mapped. Check three things. First, that `windows.pslist` or `linux.pslist` lists processes at all. Second, that the process you expect really is .NET. Third, whether it is a single-file app with the runtime built into its executable, which is not detected yet.

**`Xview` prints nothing but `Info` shows .NET processes.**
That is the clean result. `Xview` only prints assemblies with a finding. Use `--all` to see every assembly.

**`Method` says `loader records` and `Runtime list` says `n/a`.**
Expected before .NET 10. It also happens on .NET 10 when the page that leads to the runtime's list was paged out, as it was in this project's Windows test. Assemblies loaded from memory are still found. The one finding you lose is `not in runtime list`.

**`Missing` is not zero, `Headers` says `partial`, or the hash does not match a known file.**
Part of the assembly was paged out when the image was taken, and a memory image does not contain those pages. If you also have the page file or swap, Volatility may be able to use it. See its `--single-swap-locations` option.

**An assembly I expected to be flagged shows as `File`.**
It was loaded from a file that still existed when the image was taken, so the operating system accounts for it. Take the file from the disk image.

**Many `copy in memory, never loaded` rows.**
`--unreferenced` lists every .NET image the process holds as data. A PowerShell 7 process that had just compiled a class with `Add-Type` gave 171 rows. Use the option on one process at a time.

**Many `generated at run time` rows.**
Normal for most real applications. They are listed because they have no image to compare, not because they are suspicious.

**`not in runtime list` in a process that looks clean.**
The loader keeps a record for an image it opened even when the assembly was later unloaded, or was only opened to read its metadata. Compare with the other assemblies the process loaded before drawing a conclusion.

**Linux: Volatility cannot satisfy the kernel symbol table requirement.**
There is no symbol table for the exact kernel in the image. See [Symbols](#symbols).

**Linux: no processes are listed on an image from a virtual machine.**
While building the test image for this project, Volatility listed no processes when the guest used 5-level paging. If you control the VM, turn it off before capturing. Under QEMU that is `-cpu max,la57=off`, as [`demo/linux/capture.py`](../demo/linux/capture.py) does.

**Windows: the first run stops while fetching symbols.**
Volatility is downloading the kernel's symbols from Microsoft. On a machine without internet access, prepare the symbols on another machine first, as the Volatility documentation describes.

**A run is slow.**
The loader-record search reads the writable private memory of every .NET process. Use `--pid` to limit it once `Info` has shown you where to look.

## References

- [Volatility 3 documentation](https://volatility3.readthedocs.io/)
- [dwarf2json](https://github.com/volatilityfoundation/dwarf2json), for making Linux symbol tables
- [.NET data contract descriptor](https://github.com/dotnet/runtime/blob/main/docs/design/datacontracts/contract-descriptor.md), the format read in step 2 of the method
- [.NET Loader contract](https://github.com/dotnet/runtime/blob/main/docs/design/datacontracts/Loader.md), the runtime structures the plugin walks
- [ECMA-335](https://ecma-international.org/publications-and-standards/standards/ecma-335/), the standard that defines .NET metadata
- [MITRE ATT&CK T1620, Reflective Code Loading](https://attack.mitre.org/techniques/T1620/), the technique these plugins detect
- Manna, Case, Ali-Gombe and Richard, [Memory analysis of .NET and .Net Core applications](https://dfrws.org/wp-content/uploads/2022/07/2022_usa_paper-memory_analysis_of_net_and_net_core_applications.pdf), DFRWS USA 2022
