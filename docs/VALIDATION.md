# Validation

Sections 1 to 4 are from 24 December 2026, using Volatility 3 2.28.2. Section 5 repeats the Linux tests on an image rebuilt from scratch the next day, and section 6 is a real Windows 11 PC captured that same day. The ground-truth run was repeated on the development version (2.29.0, commit `d65e75a`) and gave the same passes.

## 1. Ground truth on a Linux image

One Ubuntu 24.04 VM (kernel 6.8.0-31, 2.5 GB of RAM) ran ten .NET processes. Just before the capture, each process printed the assemblies .NET said it had loaded. `tests/validate.py` compares that with the plugin output.

| PID | Runtime | Scenario | Files found | Without a file | Hash |
|---|---|---|---|---|---|
| 94 | 10.0.16 | Loaded from bytes | 10 of 10 | 1 of 1 | Match |
| 103 | 10.0.16 | Loaded from bytes, collectible context | 10 of 10 | 1 of 1 | Match |
| 112 | 10.0.16 | Loaded from a file, then deleted | 10 of 10 | 1 of 1 | Match |
| 121 | 10.0.16 | Clean | 10 of 10 | 0 of 0 | |
| 130 | 8.0.34 | Loaded from bytes | 10 of 10 | 1 of 1 | Match |
| 139 | 8.0.34 | Clean | 10 of 10 | 0 of 0 | |
| 148 | 10.0.16 | Clean web app | 93 of 93 | 0 of 0 | |
| 169 | 8.0.34 | Clean web app | 91 of 91 | 0 of 0 | |
| 190 | 9.0.22 | PowerShell, loaded from bytes | 54 of 54 | 1 of 1 | Match |
| 207 | 8.0.33 | PowerShell, clean | 52 of 52 | 0 of 0 | |

- **Found:** 350 of 350 file-backed assemblies and 5 of 5 without a file.
- **False alarms:** none in the clean processes.
- **Extra entries:** ten assemblies were listed that the processes had not printed. All are normal framework files. The PowerShell ones fit `Start-Sleep`, which runs after the list is printed and lives in one of them.

`linux.malware.malfind` returned no rows for this image.

## 2. Tampering

`tests/tamper.py` edits a copy of the image.

| Change | Runtime | Result |
|---|---|---|
| PE headers zeroed | .NET 10 | Reported as `MZ/PE wiped`. Name, imports and strings still recovered |
| PE headers and metadata signature zeroed | .NET 8 | Reported as `MZ/PE/metadata wiped`. Name, imports and strings still recovered |
| Entry removed from the runtime's list | .NET 10 | Reported as `not in runtime list` |

`linux.malware.malfind` returned no rows for the tampered copy either.

## 3. Noise compared with a signature search

| PID | `BSJB` signatures in the process | Assemblies without a file |
|---|---|---|
| 94 | 26 | 1 |
| 130 | 28 | 1 |
| 190 | 171 | 1 |

## 4. Windows runtimes under Wine

Microsoft's Windows builds were run under Wine 9 and read live with `tests/live.py`. This tests the runtime structures, but not the Windows plugin front end or a Windows RAM image.

| Runtime | Loaded from bytes | Hash |
|---|---|---|
| .NET 10.0.16, 64-bit | Found by both sources | Match |
| .NET 10.0.16, 32-bit | Found by both sources | Match |
| .NET 8.0.33, 32-bit | Found by loader record | Match |

## 5. Rebuilt from scratch

On 25 December 2026 the Linux image was built again from nothing with `sh demo/linux/build.sh`, and every test that needs only the image was repeated. The host was macOS on Apple Silicon. Docker Desktop ran QEMU 8.2.2, which emulated the x86-64 guest. The guest used the same kernel (6.8.0-31-generic) and 2.5 GB of RAM, and the symbol table was made with dwarf2json 0.9.0. Volatility 3 was 2.28.2.

Process IDs differ slightly from section 1 because the guest was built separately.

| PID | Runtime | Scenario | Files found | Without a file | Hash |
|---|---|---|---|---|---|
| 93 | 10.0.16 | Loaded from bytes | 10 of 10 | 1 of 1 | Match |
| 102 | 10.0.16 | Loaded from bytes, collectible context | 10 of 10 | 1 of 1 | Match |
| 111 | 10.0.16 | Loaded from a file, then deleted | 10 of 10 | 1 of 1 | Match |
| 120 | 10.0.16 | Clean | 10 of 10 | 0 of 0 | |
| 129 | 8.0.34 | Loaded from bytes | 10 of 10 | 1 of 1 | Match |
| 138 | 8.0.34 | Clean | 10 of 10 | 0 of 0 | |
| 147 | 10.0.16 | Clean web app | 93 of 93 | 0 of 0 | |
| 172 | 8.0.34 | Clean web app | 91 of 91 | 0 of 0 | |
| 197 | 9.0.22 | PowerShell, loaded from bytes | 54 of 54 | 1 of 1 | Match |
| 217 | 8.0.33 | PowerShell, clean | 52 of 52 | 0 of 0 | |

- **Found:** 350 of 350 file-backed assemblies and 5 of 5 without a file, as in section 1.
- **False alarms:** none in the clean processes.
- **Extra entries:** ten, all normal framework files, as in section 1.
- **Tampering:** `tests/tamper.py` was run on PIDs 93, 129 and 102. The three changes were reported as `MZ/PE wiped`, `MZ/PE/metadata wiped` and `not in runtime list`. `linux.dotnet.Inspect` still listed the URL, imports, methods and strings of both wiped assemblies.
- **`linux.malware.malfind`:** no rows, on the image and on the tampered copy.
- **`Xview --unreferenced`:** in the clean process 120, which reads the payload's bytes but never loads them, it reported the copy as `copy in memory, never loaded`.

The signature-search counts in section 3 and the Wine runs in section 4 were not repeated.

This image is published as a [release](https://github.com/Enoch208/vol3-dotnet/releases/tag/linux-sample-1), with its symbol table, ground truth and checksums. The SHA256 of the unpacked image is `7b2ad475e3294b2e8b759d3ce4168c328291130c33101d862dc96a1ec52564ab`. It was downloaded into a fresh clone of the repository and the ground-truth comparison passed again.

The exact commands and the full output are in [demo/linux/README.md](../demo/linux/README.md).

## 6. A real Windows 11 PC

On 25 December 2026 the RAM of a Windows 11 PC in everyday use was captured with WinPmem (`winpmem_mini_x64_rc2.exe`). The PC ran build 26100, and the capture is 20,124,270,592 bytes. Before the capture, `demo/windows/target.ps1` was started in three versions of PowerShell. Each one compiled a small assembly, loaded it from bytes, deleted the file, and printed the SHA256.

| PID | Process | Runtime | Without a file | Hash |
|---|---|---|---|---|
| 20588 | Windows PowerShell, 64-bit | .NET Framework 4.8 | 1 of 1 | Match |
| 28144 | Windows PowerShell, 32-bit | .NET Framework 4.8 | 1 of 1 | Match |
| 26844 | PowerShell 7.6 | .NET 10.0.16 | 1 of 1 | Match |

`windows.dotnet.Inspect` listed the URL, methods and strings of all three. `windows.malware.malfind` returned 408 rows for the three processes, and none of them covered a planted assembly.

**Faults found and fixed.** This was the first run on a Windows image, and it showed two faults.

- **Paged-out file names.** Windows had paged out the names of many mapped files, and the plugin took a missing name to mean a missing file. It now asks the kernel whether a file object is attached.
- **Empty version record.** `clr.dll` holds an empty version record ahead of the real one, so the version was shown as `0.0.0.0`. Empty records are now skipped.

| All 24 .NET processes, 820 assemblies | Before | After |
|---|---|---|
| Rows from `Xview` | 237 | 10 |
| Planted assemblies among them | 3 | 3 |
| Other rows | 234 | 7 |

The seven other rows belong to one third-party service. The kernel has no file for that memory, so the finding is correct, but the contents were paged out and could not be identified.

**What this run does not show.**

- **The runtime's own list.** The data contract descriptor in `coreclr.dll` was on a page that was not in the capture for PID 26844, and all 24 processes were read from loader records alone.
- **Full assembly lists.** The script prints how many assemblies were loaded, not which ones. It printed 23, 22 and 75, and the plugin found 24, 21 and 80. The difference has not been explained.
- **Tampering.** The tampering tests were not run on this capture.

The capture holds personal data, so it is not published. The Linux tests in section 5 were repeated after the fixes and gave the same results: 10 of 10 processes pass, and the `Xview` output is identical.

## 7. Still to do

- [ ] Windows image: .NET 8 and .NET 9
- [ ] Windows image: .NET 10 with the runtime's list in memory
- [ ] Windows image: the tampering tests
- [ ] Windows image: compare the full list of assemblies by name
- [ ] Windows image from a clean VM, which can be published
