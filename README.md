# vol3-dotnet

**.NET memory forensics for Volatility 3.** Find the assemblies a process loaded straight from memory, and get them back.

![Volatility 3](https://img.shields.io/badge/Volatility%203-2.28%2B-1f6feb)
![Python](https://img.shields.io/badge/python-3.8%2B-3776ab)
![Images](https://img.shields.io/badge/images-Windows%20%7C%20Linux-555)
![Runtimes](https://img.shields.io/badge/.NET-8%20%7C%209%20%7C%2010-512bd4)
![License](https://img.shields.io/badge/license-VSL%201.0-2ea44f)

Attackers load .NET code from a byte array so that no file ever reaches the disk. `Assembly.Load(bytes)` is one line of PowerShell, and the same technique is behind Cobalt Strike's `execute-assembly` and most C# loaders. To Volatility 3 that process looks ordinary: no injected region, no odd module, nothing for `malfind` to flag.

These plugins list every .NET assembly a process has loaded, point out the ones no file accounts for, and recover them with a hash you can search for.

```text
$ vol -p plugins -f sample.elf linux.dotnet.Xview
PID  Process  Base            Name         Runtime list  Loader record  Headers  Mapped file  Finding
94   dotnet   0x7e5705c7e000  DemoPayload  True          True           ok       False        loaded from memory
112  dotnet   0x76a2f367f000  DemoPayload  True          True           ok       False        file deleted from disk
```

## Contents

- [Quick start](#quick-start)
- [Plugins](#plugins)
- [How it works](#how-it-works)
- [Findings explained](#findings-explained)
- [Validation](#validation)
- [Compatibility](#compatibility)
- [Tests](#tests)
- [Repository layout](#repository-layout)
- [Limits](#limits)
- [Credit](#credit)
- [License](#license)

## Quick start

You need Volatility 3 (tested with 2.28.2). There is nothing else to install: the plugins are pure Python and use only the standard library and Volatility itself.

```bash
pip install volatility3
git clone https://github.com/Enoch208/vol3-dotnet
cd vol3-dotnet
```

Point Volatility at the `plugins` directory with `-p`:

```bash
# Which processes run .NET, and do any hold an assembly without a file?
vol -p plugins -f memory.raw windows.dotnet.Info

# Show only the assemblies without a file, and save them
vol -p plugins -f memory.raw windows.dotnet.Assemblies --no-file --dump

# What can the recovered assembly do?
vol -p plugins -f memory.raw windows.dotnet.Inspect --pid 4812
```

Use `linux.dotnet.*` for Linux images. Every plugin accepts `--pid` to limit the run to chosen processes.

## Plugins

Each plugin exists as `windows.dotnet.<Name>` and `linux.dotnet.<Name>`.

| Plugin | Question it answers | Options |
|---|---|---|
| `Info` | Which processes run .NET, which version, and how many assemblies have no file? | `--pid` |
| `Assemblies` | What is loaded, where did it come from, and what is its hash? | `--pid`, `--no-file`, `--dump` |
| `Xview` | Do the runtime, the loader, the image headers and the OS agree? | `--pid`, `--all`, `--unreferenced` |
| `Inspect` | What can a recovered assembly do? | `--pid` |

**`Info`** is the triage view: one row per .NET process, with the runtime path, its version, the analysis method available, the assembly count and the number without a file.

**`Assemblies`** gives base, size, kind, name, version, MVID, path, missing bytes and SHA256 for each assembly. With `--dump`, every assembly without a file is written out as `dotnet.<pid>.<base>.dll`, ready for dnSpy or ILSpy.

**`Xview`** is a cross-view. It shows only rows with a finding unless you pass `--all`. `--unreferenced` also lists valid .NET images sitting in private memory that the loader never opened, such as a payload that was staged but not yet run.

**`Inspect`** reads the metadata of each assembly without a file and reports, in this order: URLs and IP addresses, native imports (P/Invoke), notable API references (network, process, code loading, cryptography, native memory, registry, PowerShell), methods, and strings. It reports facts and assigns no score.

## How it works

The plugins compare two independent sources inside the process with what the operating system knows.

```mermaid
flowchart LR
    A[Memory image] --> B[Processes and<br/>memory regions]
    B --> C{.NET runtime<br/>mapped?}
    C --> D[Runtime list<br/>data contract, .NET 10]
    C --> E[Loader records<br/>every tested version]
    D --> F[Merge by<br/>image base]
    E --> F
    F --> G[Compare with OS view<br/>file mapped? deleted?]
    G --> H[Finding +<br/>recovered assembly]
```

**1. The runtime's own list (.NET 10).** Since .NET 9 the runtime carries a description of its internal structures, the data contract descriptor, for Microsoft's debuggers. In .NET 10 it covers the list of loaded assemblies. The plugins read the descriptor from the memory image, so they contain no hard-coded offsets. See [`contract.py`](plugins/dotnet/contract.py) and [`runtime.py`](plugins/dotnet/runtime.py).

**2. Loader records (every version tested).** For each image it opens, the runtime keeps a small record:

```text
vtable*   base*   size (4)   flags (4)   NT headers*   CLI header*        * = pointer-sized
```

The record checks itself. The vtable must point into the runtime module, both header pointers must fall inside the image that `base` names, and `size` must fit the memory mapped there. That is enough to find the records without symbols or version-specific offsets, and it still works after the image headers have been wiped. See [`loader.py`](plugins/dotnet/loader.py).

**3. The OS view.** Each image base is looked up in the process's memory regions (VADs on Windows, VMAs on Linux). An assembly that the runtime loaded but no file backs is the lead. See [`analysis.py`](plugins/dotnet/analysis.py).

The second source is what makes older runtimes precise. One PowerShell process in the test image held 171 .NET metadata signatures. Exactly one belonged to an assembly loaded from memory, and that is the one the plugin reported.

## Findings explained

| Finding | Meaning |
|---|---|
| `loaded from memory` | Loaded with no path and no file |
| `file deleted from disk` | Loaded from a file that has since been removed |
| `path given but not mapped from it` | .NET reports a path, but the memory is not mapped from that file |
| `MZ/PE/metadata wiped` | The assembly is loaded, but its headers are gone |
| `not in runtime list` | The loader has a record that the runtime's list lacks. It may be unlinked, unloaded, or opened only for inspection |
| `generated at run time` | Code created by the program itself. Common in clean software |
| `copy in memory, never loaded` | A valid .NET image in private memory with no loader record (`--unreferenced` only) |

These are leads, not verdicts. Some legitimate software loads plugins from memory.

## Validation

Method and full results are in [docs/VALIDATION.md](docs/VALIDATION.md). In short:

| Test | Result |
|---|---|
| Ten Linux processes on .NET 8, 9 and 10, checked against what each process printed | 350 of 350 file-backed assemblies found |
| Assemblies loaded from bytes, or from a file that was then deleted | 5 of 5 recovered, SHA256 matches the original |
| Clean console apps, web apps and PowerShell | No false alarms |
| Image edited to wipe PE headers, wipe the metadata signature, or unlink the runtime's list entry | All 3 cases reported |
| `linux.malware.malfind` on the same images | No rows |
| Microsoft's Windows runtimes read live under Wine, 64-bit and 32-bit | Found, SHA256 matches |

**Not yet tested on a real Windows memory image.** The Windows front end and .NET Framework support are written but unproven. [demo/windows/README.md](demo/windows/README.md) has the steps to produce a test capture, and results are welcome.

## Compatibility

| Runtime | Linux image | Windows runtime under Wine | Windows image |
|---|---|---|---|
| .NET 10 | Pass | Pass, 64-bit and 32-bit | Not tested yet |
| .NET 9 | Pass | Not tested | Not tested yet |
| .NET 8 | Pass | Pass, 32-bit | Not tested yet |
| .NET Framework 4.x | n/a | n/a | Not tested yet |

The kernel must be 64-bit Intel. 32-bit processes on a 64-bit system are supported.

## Tests

The unit tests need no memory image. They build a fake process around a small harmless fixture assembly and check record finding, 32-bit and 64-bit layouts, deleted files, wiped headers, missing pages, capability summaries and tolerance of corrupt metadata.

```bash
pip install volatility3 pytest
pytest
```

Three more tools work on real data:

| Script | Purpose |
|---|---|
| [`tests/validate.py`](tests/validate.py) | Compares `linux.dotnet.Assemblies` output with the ground truth each demo process printed |
| [`tests/tamper.py`](tests/tamper.py) | Edits a copy of an image the way an attacker would, to test detection |
| [`tests/live.py`](tests/live.py) | Runs the engine on a live Linux or Wine process through `/proc/<pid>/mem`, for checking a new .NET version quickly |

To rebuild the Linux test image yourself, [`demo/linux`](demo/linux) holds the demo apps, the `init` script that starts the ten processes, and [`capture.py`](demo/linux/capture.py), which boots the disk under QEMU and saves the RAM.

## Repository layout

```text
plugins/
  dotnet/            Shared engine, independent of the operating system
    loader.py          Finds loader records
    contract.py        Reads the .NET data contract descriptor
    runtime.py         Walks the runtime's assembly list (.NET 10)
    analysis.py        Merges both sources with the OS view and words the finding
    image.py           Reads one image, including images with wiped headers
    metadata.py        Tolerant ECMA-335 metadata reader
    capabilities.py    Summarises what an assembly can do
    process.py         Memory regions and typed reads for one process
    views.py           The four plugins, written once
  linux/dotnet.py    Linux front end: process list and VMAs
  windows/dotnet.py  Windows front end: process list and VADs
tests/               Unit tests, validation, tampering and live-process tools
demo/                Everything needed to reproduce the test images
docs/VALIDATION.md   Results and method
```

## Limits

- Single-file apps that build the runtime into their own executable are not detected yet.
- Memory that was paged out cannot be recovered. The `Missing` column gives the number of absent bytes, and the hash will not match the original.
- An attacker with code in the process can also forge or destroy loader records.
- `not in runtime list` is only available on .NET 10.

## Credit

Manna, Case, Ali-Gombe and Richard, [Memory analysis of .NET and .Net Core applications](https://dfrws.org/wp-content/uploads/2022/07/2022_usa_paper-memory_analysis_of_net_and_net_core_applications.pdf) (DFRWS USA 2022), built .NET plugins for Volatility 2 and inspired this work.

## License

Released under the [Volatility Software License 1.0](LICENSE.txt), the same license as Volatility 3. You may use, share and build on this software for free. If you share changes or software built with it, you must publish their source under the same license.
