# Import consolidated into Settings › Vault management (2026-11-17)

## Entry points

| Place | Before | After |
|---|---|---|
| Dashboard › Tools | Import a vault | removed |
| Unlock screen (vaults exist) | Import vault | removed |
| Welcome screen (no vault registered) | Import an existing .phvault file | kept (first-run recovery) |
| Settings | Import a vault | Settings › Vault management › Import vault |

The import route renders only when a vault is unlocked or no vault is registered.

## One workflow

Picker: one `OpenDocument` launcher, registered in `PhspmRoot` (activity lifetime). The picked file is held in
`MainViewModel.pendingImport`. Import: `MainViewModel.importPicked` → `VaultSession.importVault` (validate,
decrypt, verify, store, re-read, register, roll back on failure). Screens contain no crypto or persistence code
(guarded by `ImportEntryPointTest`).

## Tools defect — what was found

In the source delivered earlier, Tools, Settings and the unlock screen all navigated to the same route, the same
`ImportVaultScreen` and the same `importFrom`. There was no Tools-specific import code, so the Tools-only failure
cannot be explained from that source alone; if the project on the build machine differs, that difference is the
place to look.

A real lifecycle defect affected every import started while a vault was unlocked (Tools and Settings), not the
locked unlock-screen path: the picker launcher and the chosen file belonged to the import screen. If the vault
locked while the picker was open (screen off, inactivity timeout, "lock when leaving the app"), the lock handler
removed the import screen and the chosen file was lost. Fixed by moving the launcher and the chosen file to
activity-lifetime owners. Whether this is the Tools failure on the device is **unconfirmed**.

## Vault management

Current vault (name, format, credential count, vault id, local id), registered vaults (name, date added, short
local id), Switch (locks and preselects that vault on the unlock screen), Remove (per vault, with confirmation),
Import, Export, Create, Lock. Nothing is merged or overwritten.

## Verification

JVM: 81 core + 17 app tests pass (non-Gradle runner). App sources type-checked against android.jar 35 + stubs.
Not run: Gradle `test`, `assembleDebug`, instrumentation tests, the device. No APK was produced.
