# Security Policy

## Scope and intended use

BKYsu v1.0.0 is an on-device, per-boot-cycle KernelSU-compatible module activation
tool for the `HUAWEI MatePad Air BKY-W20N` running `Linux 5.10.43`. It is intended
only for device owners and security researchers working on hardware they own or
are explicitly authorized to test. Using it on a device you do not control may
violate law and is prohibited.

Activation lives only in the current boot cycle: a reboot removes the loaded
module and the next activation is again performed by the user. BKYsu does not
flash images or modify physical partitions.

## Key handling

- The Android app generates a 2048-bit RSA ADB key pair locally and keeps both
  halves in its own app-private sandbox. No private key is shipped in this
  repository, in the APK, or in the kernel module.
- The app never displays or logs private key material or pairing codes.
- Authorization is granted on the phone side. In the PC-assisted first-run path,
  Android's `adbd` accepts the app's public key through the system RSA
  confirmation dialog triggered by the local handshake after `adb tcpip 5555`.
  In the Shizuku-guided path, activation runs in the Shizuku-authorized shell
  and, once native `su` is available, the app writes its public key to
  `/data/misc/adb/adb_keys` and enables port 5555. The BKY-W20N firmware has no
  wireless-debugging pairing entry, so the app's wireless pairing-code card is
  explanatory only. Removing authorization is done from Android developer
  options, by clearing app data, or by restoring the device.
- Release APKs are signed with a locally generated self-signed release key
  unless a private keystore is supplied through the environment variables
  documented in `README.md`. Keystores, `adbkey` files, `.pk8` keys and signed
  build outputs are excluded by `.gitignore` and must never be committed.

## No warranty

The software is provided "as is", without warranty of any kind, express or
implied, including but not limited to fitness for a particular purpose. The
authors are not liable for device damage, data loss, warranty voiding, or any
other consequence of use. Verify the artifact hashes with
`tools/verify_artifacts.py` and run `tools/gate_check.py` before distributing
any build.

## Reporting

Report security issues privately to the repository owner rather than in a
public issue. Do not attach real device serial numbers, private keys, pairing
codes, or host paths containing user names to reports.
