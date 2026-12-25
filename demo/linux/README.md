# Linux memory sample

This directory builds the memory image used to test the plugins, so that every number in [docs/VALIDATION.md](../../docs/VALIDATION.md) can be reproduced.

One command builds a small Linux guest, starts ten .NET processes in it, boots it under QEMU, and saves its RAM:

```bash
sh demo/linux/build.sh sample
```

The only requirement is Docker. Nothing else is installed on your machine.

## Download it instead

The image built on 25 December 2026 is published as a [release](https://github.com/Enoch208/vol3-dotnet/releases/tag/linux-sample-1), with its symbol table, ground truth and checksums. From the root of this repository:

```bash
mkdir sample && cd sample
base=https://github.com/Enoch208/vol3-dotnet/releases/download/linux-sample-1
curl -LO $base/sample.elf.gz -LO $base/sample.elf.serial -LO $base/ubuntu-6.8.0-31-generic.json.xz -LO $base/SHA256SUMS
gunzip -k sample.elf.gz
shasum -a 256 -c SHA256SUMS
mkdir -p symbols/linux && mv ubuntu-6.8.0-31-generic.json.xz symbols/linux/
cd ..
```

Every line of the checksum step should end in `OK`. On Linux, `sha256sum -c SHA256SUMS` does the same. This gives you the same `sample` directory that `build.sh` makes, and the output shown below is from this exact image.

## What you get

| File | What it is |
|---|---|
| `sample/sample.elf` | The memory image, 2.7 GB |
| `sample/sample.elf.serial` | The guest's console log. It holds the ground truth: the list of assemblies each process printed just before the capture |
| `sample/symbols/` | The kernel symbol table Volatility needs for this image |
| `sample/cache/` | The downloaded kernel packages, kept so a second run is faster |

## What it needs

- **Docker.** On a machine that is not x86-64, Docker must be able to run x86-64 containers. Docker Desktop does this out of the box.
- **About 15 GB of free disk space** while it runs, including the container images.
- **About 15 to 20 minutes,** most of it downloading. The largest download is the kernel's debug symbols at 1.7 GB, which are needed once to make the symbol table.

It downloads the Ubuntu 6.8.0-31 kernel and its debug symbols from Ubuntu, the .NET 8 and .NET 10 runtimes and SDK from Microsoft's container registry, and PowerShell 7.4 and 7.5 from PowerShell's GitHub releases.

The script has been run on macOS on Apple Silicon with Docker Desktop, where QEMU emulates the x86-64 guest.

## What is in the guest

The guest runs ten processes and then waits. [`init`](init) starts them in this order:

| # | Program | Runtime | What it does |
|---|---|---|---|
| 1 | `loader` | .NET 10 | Loads `DemoPayload` from a byte array |
| 2 | `loader` | .NET 10 | Loads it from a byte array into a collectible context, as plugin hosts do |
| 3 | `loader` | .NET 10 | Loads it from a file, then deletes the file |
| 4 | `loader` | .NET 10 | Clean. Reads the payload's bytes but never loads them |
| 5 | `loader` | .NET 8 | Loads `DemoPayload` from a byte array |
| 6 | `loader` | .NET 8 | Clean |
| 7 | `web` | .NET 10 | A clean web app that compiles regular expressions and expressions |
| 8 | `web` | .NET 8 | The same |
| 9 | PowerShell 7.5 | .NET 9 | Loads `DemoPayload` with `[Reflection.Assembly]::Load` |
| 10 | PowerShell 7.4 | .NET 8 | Clean |

`DemoPayload` is harmless. Its source is [`apps/payload/Payload.cs`](apps/payload/Payload.cs): it declares a URL, two native imports and an HTTP client so that tools have something to find, and never uses them.

## Running the plugins on it

From the root of this repository:

```bash
vol -p plugins -s sample/symbols -f sample/sample.elf linux.dotnet.Info
```

```text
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

```bash
vol -p plugins -s sample/symbols -f sample/sample.elf linux.dotnet.Xview
```

```text
PID  Process  Base            Name         Runtime list  Loader record  Headers  Mapped file  Finding
93   dotnet   0x77786d241000  DemoPayload  True          True           ok       False        loaded from memory
102  dotnet   0x7545d97cf000  DemoPayload  True          True           ok       False        loaded from memory
111  dotnet   0x70a398c0a000  DemoPayload  True          True           ok       False        file deleted from disk
129  dotnet   0x794907a15000  DemoPayload  n/a           True           ok       False        loaded from memory
147  dotnet   0x0             -            True          False          -        False        generated at run time
197  pwsh     0x7e2cb58e3000  DemoPayload  n/a           True           ok       False        loaded from memory
```

This output is from the published image. If you build your own, process IDs and addresses will differ a little. The findings should not.

## Checking against the ground truth

[`tests/validate.py`](../../tests/validate.py) compares what the plugin found with what each process printed:

```bash
vol -q -r json -p plugins -s sample/symbols -f sample/sample.elf linux.dotnet.Assemblies > assemblies.json
```

```bash
python tests/validate.py sample/sample.elf.serial assemblies.json
```

```text
 PID runtime   scenario         files missed extra   no file  hash
  93 10.0.16   memory         10/10        0     0    1/1       ok  PASS
 102 10.0.16   collectible    10/10        0     0    1/1       ok  PASS
 111 10.0.16   deleted        10/10        0     0    1/1       ok  PASS
 120 10.0.16   clean          10/10        0     0    0/0       ok  PASS
 129 8.0.34    memory         10/10        0     0    1/1       ok  PASS
 138 8.0.34    clean          10/10        0     0    0/0       ok  PASS
 147 10.0.16   web-clean      93/93        0     1    0/0       ok  PASS
       extra: Microsoft.Extensions.FileSystemGlobbing.dll
 172 8.0.34    web-clean      91/91        0     0    0/0       ok  PASS
 197 9.0.22    memory         54/54        0     5    1/1       ok  PASS
       extra: Microsoft.PowerShell.Commands.Utility.dll, Microsoft.PowerShell.MarkdownRender.dll, System.Diagnostics.TraceSource.dll, System.Net.Http.dll, System.Text.Json.dll
 217 8.0.33    clean          52/52        0     4    0/0       ok  PASS
       extra: Microsoft.PowerShell.Commands.Utility.dll, Microsoft.PowerShell.MarkdownRender.dll, System.Diagnostics.TraceSource.dll, System.Net.Http.dll
```

`files` is the number of file-backed assemblies found out of the number the process reported. `no file` is the same for assemblies without a file. `hash` is `ok` when the SHA256 of the recovered assembly equals the hash the process printed for the original.

The `extra` assemblies are ones the plugin lists and the process did not print. All of them are ordinary framework files. The runtime opened them, but the process did not list them, for example because they were opened after the list was written.

## Testing against tampering

[`tests/tamper.py`](../../tests/tamper.py) edits a copy of the image the way an attacker with code in the process could. It takes three process IDs: one whose assembly gets its PE headers wiped, one that also loses its metadata signature, and one whose entry is removed from the runtime's list. The third must be a .NET 10 process.

Take the process IDs from your own build:

```bash
grep PROC sample/sample.elf.serial
```

Then, with `vol` on your `PATH`:

```bash
python tests/tamper.py sample/sample.elf sample/tampered.elf sample/symbols 93 129 102
```

```bash
vol -p plugins -s sample/symbols -f sample/tampered.elf linux.dotnet.Xview --pid 93 102 129
```

```text
PID  Process  Base            Name         Runtime list  Loader record  Headers  Mapped file  Finding
93   dotnet   0x77786d241000  DemoPayload  True          True           wiped    False        MZ/PE wiped, loaded from memory
102  dotnet   0x7545d97cf000  DemoPayload  False         True           ok       False        not in runtime list, loaded from memory
129  dotnet   0x794907a15000  DemoPayload  n/a           True           wiped    False        MZ/PE/metadata wiped, loaded from memory
```

`linux.dotnet.Inspect` on the tampered copy still reports the URL, imports, methods and strings of both wiped assemblies.

## Files

| File | Purpose |
|---|---|
| [`build.sh`](build.sh) | The one command. Builds the two container images, then runs `guest.sh` |
| [`Dockerfile`](Dockerfile) | The guest's root filesystem, and a tools image with QEMU and dwarf2json |
| [`guest.sh`](guest.sh) | Runs inside the tools image: fetches the kernel, makes the disk, captures the RAM, makes the symbol table |
| [`capture.py`](capture.py) | Boots a disk under QEMU, waits for a marker on the console, then saves the RAM |
| [`init`](init) | The guest's first process. Starts the ten programs and prints the ground truth |
| [`demo.ps1`](demo.ps1) | The PowerShell script run by processes 9 and 10 |
| [`apps`](apps) | Source of `loader`, `web` and `DemoPayload` |
