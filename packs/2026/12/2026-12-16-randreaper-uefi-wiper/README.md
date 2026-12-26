# RandReaper: a UEFI wiper used against an Israeli manufacturer

2026-12-16

**Severity: high.** Destructive wiper deployed on multiple machines in one company that tries to replace the Windows boot loader and wipes every disk.

## What happened

ESET found [RandReaper, a new UEFI wiper written in Rust][1], on multiple machines of a construction and device manufacturing company in Israel in March 2026. Its installer, always placed as `%userprofile%\Desktop\Outlook_Installer.exe`, checks the firmware type, [zeroes `\\.\PhysicalDrive0` and rewrites the MBR on legacy BIOS][1], and on UEFI tries to replace `bootx64.efi` and `bootmgfw.efi` on the EFI System Partition with the wiper. A bug kept the installer from finding that partition, and ESET's plausible explanation is that the operators [copied `uefi_eraser.efi` by hand][1] to paths such as `C:\test\` and the Desktop and then placed it on the partition themselves. The installer also sets a Hebrew wallpaper from `%TEMP%\received_file.png`, and at boot the wiper [overwrites every disk with random data][1] behind a fake CHKDSK screen if the CPU supports RDRAND. ESET names the operators Rusty Boots, a suspected Iran-aligned actor that it [could not link to any known APT group][1]. The initial access and how the wiper ran past Secure Boot [remain unknown][1].

## Who is at risk

- The one confirmed victim is [a construction and device manufacturer in Israel][1].
- Secondary suppliers with indirect ties to Israel's defence sector. ESET thinks that link [likely drove the targeting][1].
- Windows devices with UEFI Secure Boot turned off. The wiper is unsigned, and [Secure Boot would deny it][1].
- Legacy BIOS machines, where the installer [wipes `\\.\PhysicalDrive0` itself][1] and Secure Boot plays no part.

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1542.003 | Pre-OS Boot: Bootkit | Installer tries to place the wiper as bootx64.efi and bootmgfw.efi on the EFI System Partition |
| T1082 | System Information Discovery | GetFirmwareType call and a CPUID check for RDRAND |
| T1120 | Peripheral Device Discovery | Wiper lists every block device before it overwrites them |
| T1491.001 | Defacement: Internal Defacement | Hebrew wallpaper, fake CHKDSK screen and final message |
| T1561.001 | Disk Wipe: Disk Content Wipe | Random data on every UEFI block device, zeros on PhysicalDrive0 |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged where needed, each with its source. Hashes come from [ESET's indicator file][2]. File names and paths come from the [ESET report][1]. The two boot file paths are legitimate Windows files, so treat them as context only.

## Hunts

ESET does not say how the installer reached each machine. These hunts follow what it does say: the same installer on many Desktops, stray `.efi` files, writes to the boot files and the wallpaper. Raw writes to `\\.\PhysicalDrive0` and the wipe itself happen below most endpoint logging, so they have no hunt here.

### H1: Outlook_Installer.exe started from a Desktop folder

**Hypothesis.** The RandReaper installer ran from a user Desktop under the name ESET saw on every victim.

**Data source.** Elastic Defend or Sysmon process events. Fields: `process.executable`, `process.parent.name`, `process.hash.sha1`, `host.name`, `user.name`.

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL exe = TO_LOWER(process.executable)
| WHERE exe RLIKE """.*\\users\\[^\\]+\\desktop\\outlook_installer\.exe"""
| STATS starts = COUNT(*), hosts = COUNT_DISTINCT(host.name), host_list = VALUES(host.name), users = VALUES(user.name),
        parents = VALUES(process.parent.name), hashes = VALUES(process.hash.sha1),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY exe
| SORT first_seen
```

```kql
process.executable : *Desktop*Outlook_Installer.exe
```

Sigma: [h1_outlook_installer_desktop.yml](sigma/h1_outlook_installer_desktop.yml)

**False positives and tuning.** Real Outlook setup files carry other names and do not run from the Desktop under this one. Check the hash against H6 and against the files your software deployment pushes.

**Rating.** Confidence high, noise low, cost medium.

### H2: Same program started from Desktop folders on several hosts in one day

**Hypothesis.** An operator copied one program to the Desktop of many machines and ran it there, as with the RandReaper installer, which may carry a new name next time.

**Data source.** Elastic Defend or Sysmon process events. Fields: `process.executable`, `process.name`, `process.hash.sha256`, `host.name`.

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL exe = TO_LOWER(process.executable), name = TO_LOWER(process.name)
| WHERE exe RLIKE """.*\\users\\[^\\]+\\desktop\\[^\\]+\.exe"""
| STATS starts = COUNT(*), hosts = COUNT_DISTINCT(host.name), host_list = VALUES(host.name), users = VALUES(user.name),
        parents = VALUES(process.parent.name), hashes = VALUES(process.hash.sha256),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY name, day = BUCKET(@timestamp, 1 day)
| WHERE hosts >= 3
| SORT hosts DESC
```

Sigma: none. This hunt counts hosts, so there is no KQL or Sigma version.

**False positives and tuning.** Help desk tools and portable installers that staff run from the Desktop. Exclude them by hash, not by name. Lower the host limit in small sites. A program that also appears in H3 or H4 on the same day is a strong lead.

**Rating.** Confidence low, noise medium, cost medium.

### H3: UEFI application written outside the Windows and EFI folders

**Hypothesis.** The wiper landed in a path such as `C:\test\`, `C:\` or a user profile before it was moved to the EFI System Partition.

**Data source.** Elastic Defend or Sysmon file events. Fields: `file.path`, `process.name`, `host.name`.

```esql
FROM logs-endpoint.events.file-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(file.path)
| WHERE path LIKE "*.efi"
  AND NOT path RLIKE """[a-z]:\\windows\\.*"""
  AND NOT path RLIKE """.*\\efi\\.*"""
| EVAL known_name = CASE(path RLIKE """.*\\uefi_eraser\.efi""", 1, 0)
| STATS files = COUNT_DISTINCT(path), paths = VALUES(file.path), writers = VALUES(process.name),
        known_name = MAX(known_name), first_seen = MIN(@timestamp) BY host.name
| SORT known_name DESC, first_seen
```

```kql
file.name : (*.efi or *.EFI) and not file.path : (*Windows* or *EFI*)
```

Sigma: [h3_efi_file_outside_boot_folders.yml](sigma/h3_efi_file_outside_boot_folders.yml)

**False positives and tuning.** Firmware update tools, boot media builders and Linux installers write `.efi` files to their own folders. Exclude those folders by path after you confirm the vendor. A row with `known_name` set to 1 has the file name ESET saw.

**Rating.** Confidence medium, noise medium, cost medium.

### H4: Windows boot manager or fallback loader replaced by an unexpected process

**Hypothesis.** A process other than Windows servicing wrote `\EFI\Microsoft\Boot\bootmgfw.efi` or `\EFI\Boot\bootx64.efi`, or a command copied an `.efi` file over one of them.

**Data source.** Elastic Defend or Sysmon file and process events. Fields: `file.path`, `process.name`, `process.command_line`, `host.name`. Paths on the EFI System Partition often appear as `\Device\HarddiskVolumeN\EFI\...` because the partition has no drive letter.

```esql
FROM logs-endpoint.events.file-*, logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(file.path), cmd = TO_LOWER(process.command_line), proc = COALESCE(TO_LOWER(process.name), "")
| EVAL signal = CASE(
    path RLIKE """.*\\efi\\(boot\\bootx64|microsoft\\boot\\bootmgfw)\.efi"""
      AND NOT proc IN ("trustedinstaller.exe", "tiworker.exe", "bcdboot.exe", "system"), "boot file written",
    cmd RLIKE """.*(copy|xcopy|robocopy|move|copy-item|move-item) .*(bootx64|bootmgfw|uefi_eraser)\.efi.*""", "command copies a boot file",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), paths = VALUES(file.path), commands = VALUES(process.command_line),
        processes = VALUES(process.name), users = VALUES(user.name), first_seen = MIN(@timestamp) BY host.name
| SORT first_seen
```

```kql
file.path : (*EFI*Boot*bootx64.efi or *EFI*Microsoft*Boot*bootmgfw.efi) and not process.name : ("TrustedInstaller.exe" or "TiWorker.exe" or "bcdboot.exe" or "System")
```

Sigma: [h4_boot_manager_overwrite.yml](sigma/h4_boot_manager_overwrite.yml)

**False positives and tuning.** Windows updates the boot manager through TrustedInstaller, TiWorker and bcdboot. Disk imaging, backup restore and dual boot tools also rewrite these files. Add their process names after you confirm them. The KQL and Sigma versions cover the file write only.

**Rating.** Confidence medium, noise medium, cost medium.

### H5: Desktop wallpaper set to an image in the Temp folder

**Hypothesis.** The installer dropped `received_file.png` in Temp and set it as the wallpaper, which marks a machine where it ran even if the wipe failed.

**Data source.** Elastic Defend or Sysmon registry and file events. Fields: `registry.path`, `registry.data.strings`, `file.path`, `process.name`.

```esql
FROM logs-endpoint.events.registry-*, logs-endpoint.events.file-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL key = TO_LOWER(registry.path), data = TO_LOWER(MV_CONCAT(registry.data.strings, " ")), path = TO_LOWER(file.path)
| EVAL signal = CASE(
    key RLIKE """.*\\control panel\\desktop\\wallpaper""" AND data RLIKE """.*\\appdata\\local\\temp\\[^\\]+""", "wallpaper from Temp",
    path RLIKE """.*\\appdata\\local\\temp\\received_file\.png""", "received_file.png in Temp",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), images = VALUES(registry.data.strings), files = VALUES(file.path),
        processes = VALUES(process.name), first_seen = MIN(@timestamp) BY host.name
| SORT first_seen
```

```kql
file.path : *AppData*Local*Temp*received_file.png or (registry.path : *Control*Panel*Desktop*Wallpaper and registry.data.strings : *AppData*Local*Temp*)
```

Sigma: [h5_wallpaper_image_in_temp.yml](sigma/h5_wallpaper_image_in_temp.yml)

**False positives and tuning.** Some apps set a wallpaper from a temporary copy. A Temp wallpaper on several hosts in a short time, or next to H1 or H2, is the pattern to look for.

**Rating.** Confidence low, noise medium, cost medium.

### H6: Published indicators

**Hypothesis.** A host holds or ran a RandReaper file.

**Data source.** Elastic Defend or Sysmon process and file events. Fields: `process.hash.sha1`, `file.hash.sha1`, `file.name`, `process.name`.

```esql
FROM logs-endpoint.events.*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL sha1 = TO_LOWER(COALESCE(process.hash.sha1, file.hash.sha1)),
       name = TO_LOWER(COALESCE(file.name, process.name)),
       location = COALESCE(file.path, process.executable)
| WHERE sha1 IN ("eed5dd20ba44c51d284a76604c30a731b0907b01", "f0900a55abbc0ceaca9954127bc3ba60309ad3c6")
  OR name IN ("uefi_eraser.efi", "outlook_installer.exe")
| STATS events = COUNT(*), paths = VALUES(location),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, sha1, name
| SORT first_seen
```

```kql
process.hash.sha1 : ("eed5dd20ba44c51d284a76604c30a731b0907b01" or "f0900a55abbc0ceaca9954127bc3ba60309ad3c6") or file.hash.sha1 : ("eed5dd20ba44c51d284a76604c30a731b0907b01" or "f0900a55abbc0ceaca9954127bc3ba60309ad3c6") or file.name : ("uefi_eraser.efi" or "Outlook_Installer.exe")
```

**False positives and tuning.** Hash matches are exact. File name matches are weaker, since `Outlook_Installer.exe` is a plain name. Check the path and hash of any name match.

**Rating.** Confidence high, noise low, cost medium.

## Triage

1. On a host from any hunt, check whether Secure Boot is on, for example with `Confirm-SecureBootUEFI` in PowerShell.
2. Mount the EFI System Partition read only if your tools allow it, or with `mountvol` as an administrator. Hash `\EFI\Microsoft\Boot\bootmgfw.efi` and `\EFI\Boot\bootx64.efi` and compare them with the copies under `C:\Windows\Boot\EFI\` and with the hashes in `iocs.csv`.
3. Look for `uefi_eraser.efi` anywhere on disk and for `Outlook_Installer.exe` on every Desktop.
4. Find how the installer reached the Desktop: logons, file shares and remote tools used by the same account in the hours before. Search other hosts for that account.

## Containment

1. Do not reboot a suspect host before you check its boot files. A replaced loader runs the wiper at the next boot when Secure Boot is off.
2. If a boot file is replaced, isolate the host, keep a disk image and restore the boot files from known good media before any restart.
3. Add the file hashes in [iocs.csv](iocs.csv) to the block list of your endpoint protection.

## Hardening

- Turn on [UEFI Secure Boot][1] wherever the hardware supports it, and check that it stays on.
- Apply [firmware updates promptly and retire hardware][1] that no longer gets vendor security patches.
- Monitor [changes to the boot chain and the EFI System Partition][1]. Keep H4 and H3 running all the time.
- Keep offline backups and a tested way to rebuild machines, since a wipe of every disk leaves nothing to recover locally.

## References

1. [RandReaper: UEFI wiper targets an Israeli company][1], ESET, 2026-12-16
2. [RandReaper indicators of compromise][2], ESET, undated

[1]: https://www.eset.com/blog/en/research/randreaper-uefi-wiper-targets-israeli-company/
[2]: https://github.com/eset/malware-ioc/blob/master/randreaper/README.adoc
