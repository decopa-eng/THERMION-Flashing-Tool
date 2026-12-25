THERMION OFFLINE PREVIEW - CLIENT QUALIFICATION ONLY, NOT A RELEASE

Use a fresh supported Windows 11 x64 virtual machine with a standard local
(non-administrator) account, no attached device, no connected network.
Prepare the VM and transfer this six-file kit while it is offline. Do not
disconnect your working host machine or install drivers for this test.
No SDK, runtime installation, administrator rights or self-hosted runner.

In normal Windows PowerShell in the extracted kit directory:
  & .\verify.ps1 -ArtifactDirectory . -ReceiptPath .\client-observation.json

The script honors execution policy, verifies the exact CI executable and
smoke script before staging them, refuses Server/ARM/admin/active network,
runs the actual file dialog smoke, and creates a non-overwriting sanitized
JSON observation. No network or hardware setting is modified. No upload.
The observation is not a PASS receipt by itself: fresh VM baseline,
supported edition/build, offline isolation, disconnected device and driver
compatibility require separately documented review. The script tests only
the device-disabled preview; no private firmware or brand is included.
If any assertion fails, preserve the exact error; do not weaken the gate.

The observation path is resolved from the active PowerShell filesystem
location; successful cleanup precedes the local create-new receipt. The
kit contains the same previously tested EXE, not a new build.
