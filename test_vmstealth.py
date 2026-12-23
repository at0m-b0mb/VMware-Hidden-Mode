#!/usr/bin/env python3
"""
Test suite for vmstealth.py and vmstealth_fusion_arm.py.

Pure standard-library unittest (no external dependencies), matching the
zero-dependency philosophy of the patchers themselves.  Run with:

    python3 -m unittest test_vmstealth -v
    python3 test_vmstealth.py

The tests exercise the host-side patch/scan/restore logic against temporary
VMX files; they never touch a real VM.  Guest-side PowerShell scripts are not
exercised here (no PowerShell on the CI runner) — CI validates their BOM
separately.
"""

import io
import json
import contextlib
import tempfile
import unittest
from pathlib import Path

import vmstealth
import vmstealth_fusion_arm

MODULES = (vmstealth, vmstealth_fusion_arm)

MINIMAL_VMX = (
    'displayName = "Test VM"\n'
    'ethernet0.address = "00:0C:29:AA:BB:CC"\n'
    'ethernet0.generatedAddress = "00:0c:29:aa:bb:cc"\n'
    'ethernet0.addressType = "generated"\n'
    'ethernet0.virtualDev = "e1000e"\n'
    'memsize = "8192"\n'
    'numvcpus = "4"\n'
)


@contextlib.contextmanager
def quiet():
    """Suppress the patch/scan functions' console chatter."""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        yield buf


class _TempVMXTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def write_vmx(self, content=MINIMAL_VMX, name="test.vmx"):
        p = self.tmp / name
        p.write_text(content, encoding="utf-8")
        return p

    def scan_json(self, mod, path):
        with quiet() as buf:
            rc = mod.scan_vmx(path, as_json=True)
        return rc, json.loads(buf.getvalue())


class MacHelpers(unittest.TestCase):
    def test_vmware_ouis_detected(self):
        for mod in MODULES:
            for oui in ("00:0C:29:11:22:33", "00:50:56:aa:bb:cc",
                        "00:05:69:00:00:01", "00:1C:14:ff:ff:ff"):
                self.assertTrue(mod.is_vmware_mac(oui), f"{oui} in {mod.__name__}")

    def test_real_ouis_not_flagged(self):
        for mod in MODULES:
            for oui in ("00:1B:21:00:00:01", "8C:16:45:aa:bb:cc", "D0:17:C2:00:00:00"):
                self.assertFalse(mod.is_vmware_mac(oui), f"{oui} in {mod.__name__}")

    def test_random_mac_has_given_oui_and_valid_octets(self):
        for mod in MODULES:
            mac = mod.random_mac("00:1B:21")
            self.assertTrue(mac.startswith("00:1B:21"))
            octets = mac.split(":")
            self.assertEqual(len(octets), 6)
            for o in octets:
                self.assertEqual(len(o), 2)
                self.assertTrue(0 <= int(o, 16) <= 255)

    def test_random_mac_from_real_ouis_never_vmware(self):
        for mod in MODULES:
            for oui in mod.REAL_OUIS:
                self.assertFalse(mod.is_vmware_mac(mod.random_mac(oui)))


class PatchBehaviour(_TempVMXTest):
    def test_patch_clears_all_failures(self):
        for mod in MODULES:
            p = self.write_vmx(name=f"{mod.__name__}.vmx")
            with quiet():
                mod.patch_vmx(p, aggressive=False, force=False, dry_run=False)
            _, result = self.scan_json(mod, p)
            self.assertEqual(result["summary"]["fail"], 0,
                             f"{mod.__name__}: unexpected failures")

    def test_patch_is_idempotent(self):
        for mod in MODULES:
            p = self.write_vmx(name=f"{mod.__name__}.vmx")
            with quiet():
                mod.patch_vmx(p, aggressive=False, force=False, dry_run=False)
            first = len(p.read_text().splitlines())
            with quiet():
                mod.patch_vmx(p, aggressive=False, force=False, dry_run=False)
            second = len(p.read_text().splitlines())
            # A second patch may touch at most the MAC-related lines; it must
            # never duplicate the stealth-setting block.
            self.assertEqual(first, second,
                             f"{mod.__name__}: settings duplicated on re-patch")

    def test_generated_address_no_longer_leaks_vmware_oui(self):
        """Regression: the auto-generated MAC must be rewritten, not left as the
        original VMware-OUI value."""
        for mod in MODULES:
            p = self.write_vmx(name=f"{mod.__name__}.vmx")
            with quiet():
                mod.patch_vmx(p, aggressive=False, force=False, dry_run=False)
            text = p.read_text()
            for line in text.splitlines():
                low = line.lower()
                if low.startswith("ethernet0.generatedaddress"):
                    mac = line.split('"')[1]
                    self.assertFalse(mod.is_vmware_mac(mac),
                                     f"{mod.__name__}: generatedAddress still VMware OUI: {mac}")

    def test_mac_randomised_and_set_static(self):
        for mod in MODULES:
            p = self.write_vmx(name=f"{mod.__name__}.vmx")
            with quiet():
                mod.patch_vmx(p, aggressive=False, force=False, dry_run=False)
            kv = {}
            for line in p.read_text().splitlines():
                if line.startswith("ethernet0."):
                    k, _, v = line.partition(" = ")
                    kv[k] = v.strip('"')
            self.assertFalse(mod.is_vmware_mac(kv["ethernet0.address"]))
            self.assertEqual(kv["ethernet0.addressType"], "static")

    def test_non_vmware_mac_left_unchanged(self):
        content = (
            'displayName = "Test VM"\n'
            'ethernet0.address = "00:1B:21:11:22:33"\n'
            'ethernet0.addressType = "static"\n'
            'memsize = "8192"\n'
        )
        for mod in MODULES:
            p = self.write_vmx(content, name=f"{mod.__name__}.vmx")
            with quiet():
                mod.patch_vmx(p, aggressive=False, force=False, dry_run=False)
            self.assertIn('ethernet0.address = "00:1B:21:11:22:33"', p.read_text())

    def test_backup_created_and_not_overwritten(self):
        for mod in MODULES:
            p = self.write_vmx(name=f"{mod.__name__}.vmx")
            original = p.read_text()
            with quiet():
                mod.patch_vmx(p, aggressive=False, force=False, dry_run=False)
            bak = p.with_suffix(".vmx.bak")
            self.assertTrue(bak.exists(), f"{mod.__name__}: no backup made")
            self.assertEqual(bak.read_text(), original)
            # Second patch must keep the ORIGINAL backup, not the patched state.
            with quiet():
                mod.patch_vmx(p, aggressive=False, force=False, dry_run=False)
            self.assertEqual(bak.read_text(), original,
                             f"{mod.__name__}: backup overwritten on re-patch")

    def test_dry_run_writes_nothing(self):
        """--dry-run must not modify the VMX nor create a .bak."""
        for mod in MODULES:
            p = self.write_vmx(name=f"{mod.__name__}.vmx")
            original = p.read_text()
            with quiet():
                mod.patch_vmx(p, aggressive=False, force=False, dry_run=True)
            self.assertEqual(p.read_text(), original,
                             f"{mod.__name__}: dry-run modified the VMX")
            self.assertFalse(p.with_suffix(".vmx.bak").exists(),
                             f"{mod.__name__}: dry-run created a backup")

    def test_aggressive_swaps_nic_and_disables_extras(self):
        content = (
            'displayName = "Test VM"\n'
            'ethernet0.address = "00:0C:29:AA:BB:CC"\n'
            'ethernet0.virtualDev = "vmxnet3"\n'
            'memsize = "8192"\n'
        )
        for mod in MODULES:
            p = self.write_vmx(content, name=f"{mod.__name__}.vmx")
            with quiet():
                mod.patch_vmx(p, aggressive=True, force=False, dry_run=False)
            text = p.read_text()
            self.assertIn('ethernet0.virtualDev = "e1000e"', text)
            self.assertIn('mks.enable3d = "FALSE"', text)


class RestoreBehaviour(_TempVMXTest):
    def test_restore_reverts_exactly(self):
        for mod in MODULES:
            p = self.write_vmx(name=f"{mod.__name__}.vmx")
            original = p.read_text()
            with quiet():
                mod.patch_vmx(p, aggressive=True, force=False, dry_run=False)
            self.assertNotEqual(p.read_text(), original)
            with quiet():
                mod.restore_vmx(p, force=False)
            self.assertEqual(p.read_text(), original,
                             f"{mod.__name__}: restore did not revert cleanly")


class ScanBehaviour(_TempVMXTest):
    def test_unpatched_scan_reports_failures_and_rc1(self):
        for mod in MODULES:
            p = self.write_vmx(name=f"{mod.__name__}.vmx")
            rc, result = self.scan_json(mod, p)
            self.assertEqual(rc, 1, f"{mod.__name__}: expected rc=1 on unpatched VMX")
            self.assertGreater(result["summary"]["fail"], 0)

    def test_patched_scan_returns_rc0(self):
        for mod in MODULES:
            p = self.write_vmx(name=f"{mod.__name__}.vmx")
            with quiet():
                mod.patch_vmx(p, aggressive=True, force=False, dry_run=False)
            rc, result = self.scan_json(mod, p)
            self.assertEqual(rc, 0, f"{mod.__name__}: expected rc=0 after full patch")
            self.assertEqual(result["summary"]["fail"], 0)

    def test_scan_json_structure(self):
        for mod in MODULES:
            p = self.write_vmx(name=f"{mod.__name__}.vmx")
            _, result = self.scan_json(mod, p)
            self.assertIn("file", result)
            self.assertIn("summary", result)
            self.assertIn("results", result)
            s = result["summary"]
            self.assertEqual(s["pass"] + s["warn"] + s["fail"], s["total"])
            self.assertEqual(len(result["results"]), s["total"])
            for r in result["results"]:
                self.assertIn(r["status"], ("PASS", "WARN", "FAIL"))

    def test_scan_flags_vmware_mac_as_failure(self):
        for mod in MODULES:
            p = self.write_vmx(name=f"{mod.__name__}.vmx")
            _, result = self.scan_json(mod, p)
            mac = [r for r in result["results"] if r["check"] == "MAC address"]
            self.assertTrue(mac and mac[0]["status"] == "FAIL",
                            f"{mod.__name__}: VMware MAC not flagged")


class EdgeCases(_TempVMXTest):
    def test_crlf_line_endings(self):
        content = MINIMAL_VMX.replace("\n", "\r\n")
        for mod in MODULES:
            p = self.tmp / f"{mod.__name__}.vmx"
            p.write_bytes(content.encode("utf-8"))
            with quiet():
                mod.patch_vmx(p, aggressive=False, force=False, dry_run=False)
            _, result = self.scan_json(mod, p)
            self.assertEqual(result["summary"]["fail"], 0,
                             f"{mod.__name__}: CRLF file not patched cleanly")

    def test_duplicate_keys_last_wins(self):
        content = (
            'displayName = "Test VM"\n'
            'hypervisor.cpuid.v0 = "TRUE"\n'
            'hypervisor.cpuid.v0 = "TRUE"\n'
            'memsize = "8192"\n'
        )
        for mod in MODULES:
            p = self.write_vmx(content, name=f"{mod.__name__}.vmx")
            with quiet():
                mod.patch_vmx(p, aggressive=False, force=False, dry_run=False)
            _, result = self.scan_json(mod, p)
            hv = [r for r in result["results"] if "Hypervisor CPUID" in r["check"]]
            self.assertTrue(hv and hv[0]["status"] == "PASS",
                            f"{mod.__name__}: duplicate-key resolution failed")

    def test_multi_nic_mixed_ouis(self):
        content = (
            'displayName = "Test VM"\n'
            'ethernet0.address = "00:0C:29:AA:BB:CC"\n'
            'ethernet0.addressType = "generated"\n'
            'ethernet1.address = "00:1B:21:44:55:66"\n'
            'ethernet1.addressType = "static"\n'
            'memsize = "8192"\n'
        )
        for mod in MODULES:
            p = self.write_vmx(content, name=f"{mod.__name__}.vmx")
            with quiet():
                mod.patch_vmx(p, aggressive=False, force=False, dry_run=False)
            kv = {}
            for line in p.read_text().splitlines():
                if ".address" in line and ".addressType" not in line:
                    k, _, v = line.partition(" = ")
                    kv[k.strip()] = v.strip().strip('"')
            self.assertFalse(mod.is_vmware_mac(kv["ethernet0.address"]))
            # The already-real NIC must be left untouched.
            self.assertEqual(kv["ethernet1.address"], "00:1B:21:44:55:66")


class ArmResolveVmx(_TempVMXTest):
    def test_bare_vmx_passthrough(self):
        p = self.write_vmx()
        self.assertEqual(vmstealth_fusion_arm.resolve_vmx(p), p)

    def test_bundle_resolves_to_inner_vmx(self):
        bundle = self.tmp / "My VM.vmwarevm"
        bundle.mkdir()
        inner = bundle / "My VM.vmx"
        inner.write_text(MINIMAL_VMX, encoding="utf-8")
        self.assertEqual(vmstealth_fusion_arm.resolve_vmx(bundle), inner)

    def test_bundle_with_multiple_vmx_picks_first(self):
        bundle = self.tmp / "Multi.vmwarevm"
        bundle.mkdir()
        (bundle / "b.vmx").write_text(MINIMAL_VMX, encoding="utf-8")
        (bundle / "a.vmx").write_text(MINIMAL_VMX, encoding="utf-8")
        with quiet():
            resolved = vmstealth_fusion_arm.resolve_vmx(bundle)
        self.assertEqual(resolved.name, "a.vmx")  # sorted() => first alphabetically


class Parity(unittest.TestCase):
    def test_stealth_settings_identical(self):
        self.assertEqual(vmstealth.VMX_STEALTH, vmstealth_fusion_arm.VMX_STEALTH)

    def test_aggressive_settings_identical(self):
        self.assertEqual(vmstealth.VMX_AGGRESSIVE, vmstealth_fusion_arm.VMX_AGGRESSIVE)

    def test_versions_match(self):
        self.assertEqual(vmstealth.__version__, vmstealth_fusion_arm.__version__)


if __name__ == "__main__":
    unittest.main(verbosity=2)
