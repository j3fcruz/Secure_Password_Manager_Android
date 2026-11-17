# Export → import returns 0 credentials — investigation (2026-11-17)

## Status: root cause NOT yet identified

The defect is real (reported on device). It has not been reproduced here: this environment has no Android SDK,
emulator or device, and cannot reach Google Maven / Maven Central, so Gradle, `assembleDebug` and the real SAF
picker cannot run. Every claim below says how it was checked.

## What was ruled out, and how

| Suspected failure point | Finding | Evidence |
|---|---|---|
| Stale in-memory snapshot exported | Export never used memory; it copies the stored file. Now additionally: the stored file is decrypted and must equal the vault on screen, or export is refused | code; `exportRefusesWhenTheStoredFileDoesNotMatchTheVaultOnScreen` |
| Unsaved credential changes | The screen only updates after the encrypted file is written, read back and decrypted | code (`VaultSession.mutate`); round-trip tests |
| Wrong vault / repository id at export | Export uses the open vault's local id; now logged at every stage | `diagnosticsTraceTheFlowWithoutSecrets` |
| Stream lifecycle / truncation / content:// writes | Destination is read back and compared byte for byte, then decrypted and compared | `VerifiedExportTest` (6), `failedExportWriteLeavesNoBackupAndKeepsTheVault` |
| Same-name / same-file imports collide | Each import gets a fresh, collision-checked local id; both copies open | `importingTheSameFileTwiceGivesDistinctVaultsThatBothOpen` |
| Partial registration on failure | **Was possible** (file written, database insert failed → orphan file). Fixed: rollback | `failedRegistrationLeavesNoFileAndNoRecord` |
| Persistence after import | New session over the same files reopens with all credentials | `credentialsSurviveExportThenImportAndAppRestart` |
| Coroutine cancellation | Export runs on the application scope; import result is applied before any UI navigation | code |

Mutation checks: removing the stale-file check, the import rollback, or the unique-id generation each makes its
regression test fail.

## What still differs from your device

Not exercised here: Conscrypt AES-GCM, ART, the real Downloads/MediaStore document provider, MIUI's picker, Room,
the Compose screens. The defect must be in one of these, or in the build you are running.

## Diagnostics added (to find it in one run)

`adb logcat -s PHSPM.Diag` prints one line per stage, e.g.

```
op=save stage=done localId=… vaultId=… bytes=… fp=3fa1… entries=3 result=ok
op=export stage=stored-file localId=… fp=3fa1… fileEntries=3 screenEntries=3
op=export stage=done localId=… file=My_vault.phvault fp=3fa1… entries=3 result=ok
op=import stage=read file=My_vault.phvault bytes=… fp=????
op=import stage=decoded entries=?
```

`fp` is a truncated SHA-256 of the encrypted file. If the import `fp` differs from the export `fp`, Android handed
the import a different file (or different bytes) than was written. If they match but entries differ, the defect is
in decoding on ART. If `save` lines show `entries=0`, credentials are not reaching the vault. Logged: ids, counts,
byte sizes, file names, results, error types. Never logged: passwords, keys, credential fields, vault or entry
names, decrypted content (enforced by test).
