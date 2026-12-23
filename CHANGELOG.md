# Changelog

All notable changes to **VMware Hidden Mode** are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.2.0] — 2026-12-23

### Added
- `isolation.tools.getCreds.disable` stealth setting — blocks the GetCreds
  named-pipe RPC channel that malware probes for VMware host communication.
- `tools.remindInstall` stealth setting — suppresses the VMware Tools install
  reminder popup (a visible VM indicator).
- `isolation.tools.unity.disable` stealth setting — blocks Unity mode
  (seamless Windows) named pipes that malware enumerates.
- `isolation.tools.vmxDnDVersionGet.disable` and
  `isolation.tools.guestDnDVersionSet.disable` — block the drag-and-drop
  version named-pipe channels.
- `isolation.tools.vixMessage.disable` stealth setting — blocks the VIX API
  messaging channel used by host-to-guest SDK communication.
- `tools.guestlib.enableHostInfo` stealth setting — prevents guest programs
  from querying host CPU/memory stats via the VMware GuestLib API.
- Scan checks for all new settings in `--scan` / `--json` mode (48 total).
- Guest WMI verification now checks `Win32_PointingDevice` for the VMware
  Pointing Device string (a known al-khaser detection vector).
- Guest WMI verification now checks `Win32_Fan` — absence of cooling devices
  is an al-khaser VM detection vector (advisory warning).
- `test_vmstealth.py` — a standard-library `unittest` suite (26 tests, zero
  dependencies) covering patch/scan/restore logic, MAC randomisation, the
  `generatedAddress` regression, dry-run safety, edge cases (CRLF, duplicate
  keys, multi-NIC), ARM bundle resolution, and Intel/ARM parity.
- CI: version consistency check ensures both Python scripts stay in sync.
- CI: stealth-setting parity check ensures Intel and ARM scripts have identical
  VMX_STEALTH and VMX_AGGRESSIVE dictionaries.
- CI: runs the unit-test suite on every push and pull request.

### Fixed
- `--dry-run` no longer writes a `.vmx.bak` backup — it now modifies nothing on
  disk, as documented (both Python scripts).
- MAC patcher now updates `generatedAddress` to the new randomised MAC so the
  old VMware OUI no longer leaks through auto-generated MAC metadata (both
  Python scripts).
- NIC rename now checks `$?` and warns on failure (e.g. when the target name is
  already taken) instead of falsely reporting success (both guest scripts).
- Chrome Preferences stub written with `WriteAllText` (no BOM) instead of
  `Set-Content -Encoding UTF8`, which adds a BOM in PowerShell 5.1.
- ARM guest cleaner firewall section now also checks the firewall rule
  `Description` for "VMware", matching the x64 script.
- ARM guest cleaner GPU section now sets `HardwareInformation.DacType` to
  "Internal", matching the x64 script.
- Fake-file `Random.Next()` off-by-one in image number, hour offset,
  creation-day offset, and last-access offset (exclusive upper bound);
  month/day were fixed in the previous round.

## [1.1.0] — 2026-12-12

### Added
- `--restore` flag — revert a VMX from the automatic `.vmx.bak` backup.
- `--dry-run` flag — preview what the patcher would change without writing to
  disk.
- `--force` flag — override the VM-running safety check for patch and restore.
- `--json` flag — output `--scan` results as machine-readable JSON for CI
  pipelines; exit code `0` = all pass, `1` = any fail.
- Scan now checks xHCI USB controller, MAC `addressType`, MAC
  `generatedAddress` OUI, and 11 previously-missing VMX keys (time-sync
  variants, paste, autoinstall, GUI options, MCE, tools.upgrade).
- Multi-NIC scan — all `ethernet*.virtualDev` adapters are audited, not just
  `ethernet0`.
- Guest cleaner: admin enforcement — both `.ps1` scripts abort with a clear
  error when not run as Administrator instead of silently failing.
- Guest cleaner: execution timer — elapsed seconds displayed at the end.
- Guest cleaner: `Win32_SystemEnclosure` ChassisTypes check (type 1 =
  Other = typical VM tell).
- Guest cleaner: `Win32_BIOS.SerialNumber` VM-pattern detection.
- `.editorconfig` — consistent formatting rules, including UTF-8 BOM for
  `.ps1` files.
- GitHub Actions CI workflow — validates Python compilation and PowerShell
  UTF-8 BOM on every push and PR.

### Fixed
- **JSON output pollution** — `--scan --json` printed a human-readable header
  before the JSON blob, breaking `jq` and any JSON parser.
- **NIC scan case-sensitivity** — `ethernet*.virtualDev = "VMXNET3"` (uppercase
  from VMX) was not matched against the lowercase comparisons, producing a
  misleading "confirm it is not vmxnet3" warning.
- **`restore_vmx` missing VM-running guard** — restoring a `.vmx.bak` while the
  VM was running risked corruption; now checks the lock directory.
- **`ManagementDateTimeConverter` crash** (clean_guest.ps1 uptime section) —
  the WMI → CIM migration changed `LastBootUpTime` from a DMTF string to a
  `DateTime` object, but the converter was not removed, throwing at runtime.
- **Multi-NIC rename collision** — both `.ps1` scripts renamed every VMware
  adapter to `"Ethernet"`, causing the second rename to fail silently; now
  uses indexed names (`Ethernet`, `Ethernet 2`, …).
- Read-only and empty VMX files are caught with a clear error instead of an
  unhandled `PermissionError` or silent corruption.

### Changed
- Migrated all 11 `Get-WmiObject` calls to `Get-CimInstance` in both guest
  cleaner scripts — `Get-WmiObject` is deprecated and absent in PowerShell 7+.
- Fake user-artifact timestamps now use the current year dynamically instead
  of hardcoded 2024/2023.
- Event-log clearing now reports how many non-VMware logs were also cleared
  as collateral.
- Version bumped to **1.1.0** across both Python tools.

## [1.0.0] — 2026-07-26

First tagged release. The four-tool suite (x86-64 + Apple-Silicon ARM64, host +
guest) is feature-complete and verified against a synthetic default VMware
profile (0/36 → 33/36 stealth checks passing after patch).

### Added
- `vmstealth.py` — host-side VMX stealth patcher for VMware Workstation /
  Fusion on Intel. 13 detection tiers, `--scan` audit mode, `--aggressive`
  hardware-swap mode, automatic `.vmx.bak` backup, MAC-OUI randomisation.
- `vmstealth_fusion_arm.py` — host-side VMX patcher for VMware Fusion 13+ on
  Apple Silicon (M1–M4). Accepts `.vmwarevm` bundles or raw `.vmx` paths;
  documents the Apple-SMBIOS reflect-host behaviour.
- `clean_guest.ps1` — 37-section in-guest cleaner for Windows 10/11 x64
  (registry, services, drivers, DLLs, PCI/disk/NIC/GPU/audio strings, SMBIOS,
  event logs, artifact simulation, final verification report).
- `clean_guest_arm.ps1` — in-guest cleaner for Windows 11 ARM64, including the
  Apple-SMBIOS → Dell identity patch (Section 0) and the ARM64 fingerprint note.
- `--version` flag on both Python tools.
- Project branding: logomark, hero banner, pipeline diagram, detection-tier
  infographic, and a real before/after scan capture.
- `.gitignore`, `CHANGELOG.md`, `SECURITY.md`.

### Notes
- Both PowerShell scripts ship with a UTF-8 BOM so Windows PowerShell 5.1 parses
  their non-ASCII output correctly.
- ARM64 architecture code (`Win32_Processor.Architecture = 12`) remains visible
  to native ARM64 processes and cannot be masked from inside the guest.

[1.2.0]: https://github.com/at0m-b0mb/VMware-Hidden-Mode/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/at0m-b0mb/VMware-Hidden-Mode/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/at0m-b0mb/VMware-Hidden-Mode/releases/tag/v1.0.0
