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

If `linux.pslist` works on your image, these plugins have what they need.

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
| `Version` | Runtime version, read from that module in memory |
| `Method` | `runtime list + loader records`, or `loader records` alone |
| `Assemblies` | Number of assemblies found |
| `No file` | Number of those that no file accounts for |

**What to look for.** Any process where `No file` is not zero. A process that should not be running .NET at all is also worth a look.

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
94   dotnet   0x7e5705c7e000  DemoPayload  True          True           ok       False        loaded from memory
112  dotnet   0x76a2f367f000  DemoPayload  True          True           ok       False        file deleted from disk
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
| `Path` | The path the runtime or the operating system reports, or `-` |
| `Missing` | Bytes that were absent from the memory image |
| `SHA256` | Hash of the recovered assembly |
| `File output` | Name of the saved file, or `Disabled` without `--dump` |

Saved files are named `dotnet.<pid>.<base>.dll`, for example `dotnet.94.0x7e5705c7e000.dll`. They go to the directory given with `-o`, or the current directory.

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

Example rows for the harmless demo assembly used in testing:

| Category | Value |
|---|---|
| Indicator | `https://c2.example.invalid/tasks` |
| Native import | `kernel32.dll!GetTickCount64` |
| Native import | `user32.dll!MessageBoxW` |
| Network | `System.Net.Http.HttpClient..ctor` |
| Method | `Demo.Payload::Run` |
| String | `ran:https://c2.example.invalid/tasks` |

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
   shasum -a 256 recovered/dotnet.94.0x7e5705c7e000.dll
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
Expected before .NET 10. Assemblies loaded from memory are still found. The one finding you lose is `not in runtime list`.

**`Missing` is not zero, `Headers` says `partial`, or the hash does not match a known file.**
Part of the assembly was paged out when the image was taken, and a memory image does not contain those pages. If you also have the page file or swap, Volatility may be able to use it. See its `--single-swap-locations` option.

**An assembly I expected to be flagged shows as `File`.**
It was loaded from a file that still existed when the image was taken, so the operating system accounts for it. Take the file from the disk image.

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
