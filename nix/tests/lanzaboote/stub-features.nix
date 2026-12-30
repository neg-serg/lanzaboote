{
  name = "lanzaboote-stub-features";

  nodes.machine = {
    imports = [ ./common/lanzaboote.nix ];

    virtualisation.tpm.enable = true;
  };

  testScript =
    { nodes, ... }:
    (import ./common/image-helper.nix { inherit (nodes) machine; })
    + (import ./common/efivariables-helper.nix)
    + ''
      import base64
      import struct

      def read_raw_bytes(var):
          b64 = machine.succeed(f"base64 -w0 /sys/firmware/efi/efivars/{var}-{SD_LOADER_GUID}")
          # First 4 bytes are efivarfs attributes
          return base64.b64decode(b64)[4:]

      def read_strict_utf16(var):
          raw = read_raw_bytes(var)
          text = raw.decode("utf-16-le")
          assert text.endswith("\x00"), f"{var} is not NUL-terminated: {raw.hex()}"
          assert "\x00" not in text[:-1], f"{var} has embedded NUL bytes: {raw.hex()}"
          return text[:-1]

      def assert_stub_bootctl_features():
          out = machine.succeed("LC_ALL=C.UTF-8 bootctl status")
          stub = out.split("Current Stub:")[1].split("Random Seed:")[0]
          expected_ok = [
              "Stub reports loader partition information",
              "Stub reports stub partition information",
              "Picks up credentials from boot partition",
              "Picks up system extension images from boot partition",
              "Measures kernel+command line+sysexts",
              "Support for passing random seed to OS",
          ]
          expected_not_ok = [
              "Stub reports network boot URL",
              "Picks up configuration extension images from boot partition",
              "Pick up .cmdline from addons",
              "Pick up .cmdline from SMBIOS Type 11",
              "Pick up .dtb from addons",
              "Stub understands profile selector",
              "Stub measures SMBIOS information",
          ]
          for name in expected_ok:
              assert f"✓ {name}" in stub, f"Expected ✓ for {name!r} in stub section:\n{stub}"
          for name in expected_not_ok:
              assert f"✗ {name}" in stub, f"Expected ✗ (honestly unimplemented) for {name!r} in:\n{stub}"

      machine.succeed("mount -t securityfs securityfs /sys/kernel/security 2>/dev/null || true")

      with subtest("StubFeatures advertises only implemented features"):
          features = struct.unpack("<Q", read_raw_bytes("StubFeatures"))[0]
          expected_features = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 10)
          assert features == expected_features, f"Unexpected StubFeatures: {features:#x}, expected {expected_features:#x}"

      with subtest("Stub partition variables and PCR image variable are exported"):
          assert_variable_string("StubPcrKernelImage", "11")
          assert_variable_string("StubDevicePartUUID", "a3c9c5a1-1a9a-451c-bdac-a80bacb4170b")
          machine.succeed(f"test -e /sys/firmware/efi/efivars/StubImageIdentifier-{SD_LOADER_GUID}")

      with subtest("bootctl reports honest checkmarks under systemd-boot"):
          assert_stub_bootctl_features()

      with subtest("systemd-measure accepts THREE_PCRS without warnings"):
          out = machine.succeed("/run/current-system/sw/lib/systemd/systemd-measure status --bank sha256 2>&1")
          assert "does not support measuring itself" not in out, out
          assert "Failed to parse EFI variable" not in out, out

      with subtest("Global and local companions are measured into PCR 12 and PCR 13 with UTF-16 strings"):
          machine.succeed("""
              set -e
              mkdir -p /boot/loader/credentials /boot/loader/extensions
              echo global-cred > /boot/loader/credentials/test-global.cred
              dd if=/dev/urandom of=/boot/loader/extensions/test-global.raw bs=1024 count=4 status=none
              UKI=$(ls /boot/EFI/Linux/nixos-*.efi | head -n 1)
              mkdir -p "$UKI.extra"
              echo local-cred > "$UKI.extra/test-local.cred"
              dd if=/dev/urandom of="$UKI.extra/test-local.raw" bs=1024 count=4 status=none
              sync
          """)
          machine.crash()
          machine.start()
          machine.succeed("mount -t securityfs securityfs /sys/kernel/security 2>/dev/null || true")

          assert read_strict_utf16("StubPcrKernelParameters") == "12"
          assert read_strict_utf16("StubPcrInitRDSysExts") == "13"
          assert_stub_bootctl_features()

          event_log = base64.b64decode(
              machine.succeed("base64 -w0 /sys/kernel/security/tpm0/binary_bios_measurements")
          )
          for desc, expected_count in [
              ("Credentials initrd", 1),
              ("Global credentials initrd", 1),
              ("System extension initrd", 2),
          ]:
              count = event_log.count(desc.encode("utf-16-le"))
              assert count == expected_count, f"Event {desc!r} found {count} times, expected {expected_count}"

      with subtest("Stub fallback processes random seed when booted directly without loader"):
          seed_before = machine.succeed("sha256sum /boot/loader/random-seed").split()[0]
          machine.succeed("cp /boot/EFI/Linux/nixos-generation-1-*.efi /boot/EFI/BOOT/BOOTX64.EFI")
          machine.succeed("sync")
          machine.crash()
          machine.start()

          seed_after = machine.succeed("sha256sum /boot/loader/random-seed").split()[0]
          assert seed_before != seed_after, "lanzastub did not refresh /loader/random-seed when booted directly"
          assert_stub_bootctl_features()
    '';
}
