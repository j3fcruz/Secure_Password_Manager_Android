# Export crash — investigation and fix (2026-11-17)

## Evidence available

`export-crash.log` was not attached to the request, so the diagnosis below comes from reading the export
path and the dependency graph, not from the stack trace. **It is unconfirmed until the log is compared with
the expected trace**:

```
java.lang.IllegalArgumentException: Can only use lower 16 bits for requestCode
    at androidx.fragment.app.FragmentActivity.checkForValidRequestCode(FragmentActivity.java)
    at androidx.fragment.app.FragmentActivity.startActivityForResult(FragmentActivity.java)
    at androidx.core.app.ActivityCompat.startActivityForResult(ActivityCompat.java)
    at androidx.activity.ComponentActivity$... ActivityResultRegistry.onLaunch
    at androidx.activity.result.ActivityResultRegistry$... .launch
    ... ManagedActivityResultLauncher.launch   <- ExportVaultScreen "Choose location and export"
```

If the log shows a different exception, this fix is not the fix for that crash.

## Root cause (by code and dependency analysis)

- `MainActivity` extends `FragmentActivity` (required by `BiometricPrompt`).
- The only thing that brought `androidx.fragment` into the build was `androidx.biometric:1.1.0`, which depends
  on fragment 1.2.x. Nothing declared a newer one.
- In fragment < 1.3.0, `FragmentActivity.startActivityForResult` rejects request codes above 0xFFFF.
- The Activity Result API (`rememberLauncherForActivityResult` → `ActivityResultRegistry`) always uses request
  codes ≥ 0x10000.
- So the call `saver.launch("<name>.phvault")` in the export screen throws on the main thread before the system
  file picker opens. The same defect affects the import picker and the "set autofill service" button.

Originating source: `app/build.gradle.kts` (missing dependency), triggered from
`ui/screens/ToolScreens.kt` `ExportVaultScreen` → `saver.launch(...)`.

## Fix

1. `gradle/libs.versions.toml`, `app/build.gradle.kts`: explicit `androidx.fragment:fragment:1.8.5`.

Defects found in the same workflow while tracing it (none of them the crash, all could lose or fake a backup):

2. **Export lost when the vault auto-locks while the picker is open.** The launcher lived in the export screen,
   which is removed on lock, and the export required an unlocked vault. Result: an empty file at the
   destination and no export. Now the launcher is registered in `PhspmRoot`, the vault to export is remembered
   in the view model, and the export copies the already-encrypted file, which needs no key.
3. **A failed write left a partial or empty file behind.** `VerifiedExport` now removes the document on any
   failure and reports whether removal worked.
4. **An export result arriving while another operation was running was silently dropped.** Export no longer
   goes through the "busy → ignore" guard.
5. **No picker on the device** (`ActivityNotFoundException`) is caught for export and import.
6. Only structurally valid PHV files can be written; there is no plaintext path.

## Verification

| Check | Status |
|---|---|
| Export failure modes, clean-up, non-vault data refused (`VerifiedExportTest`, 6 tests) | TESTED in sandbox |
| Export → read file → decrypt with password → identical vault (`ExportImportRoundTripTest`) | TESTED in sandbox |
| Dependency guard (`ActivityResultDependencyTest`, 2 tests); fails with fragment 1.2.5 | TESTED in sandbox |
| Mutation check: removing clean-up and read-back makes 5 export tests fail | TESTED in sandbox |
| All JVM tests: 81 + 2 pass | TESTED in sandbox (non-Gradle runner) |
| `:app` sources | TYPE-CHECKED against android.jar 35 + stubs |
| `./gradlew test`, `:app:assembleDebug` | **NOT RUN — no Gradle/SDK access in the sandbox** |
| Crash gone on the device; export → import on the device | **NOT VERIFIED** |
| 4 new instrumentation tests in `DeviceTests` | WRITTEN, not run |

## Remaining limitations

- Read-back verification can fail on cloud-backed providers that do not serve a file immediately after it is
  written; the export is then reported as failed and removed. Export to local storage and upload afterwards.
- If the app process is killed while the picker is open, the export does not run; the empty document is
  removed when the result arrives and the user is asked to repeat it.
- If a provider refuses deletion, the partial file stays; the message says so explicitly.
