package com.patronhubdevs.phspm

import com.patronhubdevs.phspm.about.ManifestStore
import com.patronhubdevs.phspm.about.ManifestStore.SaveResult
import com.patronhubdevs.phspm.about.ManifestStore.State
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class ManifestStoreTest {
    private fun dir() = File.createTempFile("mstore", "").apply { delete(); mkdirs(); deleteOnExit() }
    private fun json(version: String = "1.4.2", code: Int = 12) = """{
  "apkFileName": "app-release.apk",
  "apkSha256": "${"a".repeat(64)}",
  "apkSizeBytes": 1234,
  "applicationName": "Test",
  "buildTimestampUtc": "2026-11-27T05:33:04Z",
  "packageId": "com.patronhubdevs.phspm",
  "publisher": "PatronHubDevs IT Services",
  "releaseChannel": "stable",
  "schemaVersion": 1,
  "signatureScheme": "v3",
  "signingCertSha256": "${"b".repeat(64)}",
  "versionCode": $code,
  "versionName": "$version"
}
"""

    @Test fun emptyStoreHasNoManifest() = assertTrue(ManifestStore(dir()).load() is State.None)

    @Test fun saveThenLoadPreservesOriginalJsonNameAndTime() {
        val (store, d) = newStore()
        val text = json()
        assertTrue(store.save(text, "release manifest (1).json", 1_700_000_000_000) is SaveResult.Saved)
        val s = (ManifestStore(d).load() as State.Present).stored       // a fresh instance = app restart
        assertEquals(text, s.json)
        assertEquals("release manifest (1).json", s.fileName)
        assertEquals(1_700_000_000_000, s.importedAtMillis)
        assertEquals(1, s.manifest.schemaVersion)
    }

    private fun newStore(): Pair<ManifestStore, File> { val d = dir(); return ManifestStore(d) to d }

    @Test fun persistsAcrossInstances() {
        val (store, d) = newStore()
        store.save(json(), "m.json")
        assertTrue(ManifestStore(d).load() is State.Present)
    }

    @Test fun invalidManifestIsNeverStoredAndPreviousOneIsKept() {
        val (store, d) = newStore()
        store.save(json("1.0", 1), "first.json")
        val bad = store.save("{\"not\":\"a manifest\"}", "bad.json")
        assertTrue(bad is SaveResult.Rejected)
        val kept = (ManifestStore(d).load() as State.Present).stored
        assertEquals("first.json", kept.fileName)
        assertEquals(1L, kept.manifest.num("versionCode"))
        assertTrue(File(d, "release-manifest.envelope.tmp").exists().not())
    }

    @Test fun replacementOverwritesAtomically() {
        val (store, d) = newStore()
        store.save(json("1.0", 1), "first.json")
        store.save(json("2.0", 2), "second.json")
        val s = (ManifestStore(d).load() as State.Present).stored
        assertEquals("second.json", s.fileName)
        assertEquals(2L, s.manifest.num("versionCode"))
    }

    @Test fun removeDeletesOnlyThePrivateCopy() {
        val (store, d) = newStore()
        val original = File(d, "user-original.json").apply { writeText(json()) }
        store.save(original.readText(), original.name)
        assertTrue(store.remove())
        assertTrue(ManifestStore(d).load() is State.None)
        assertTrue(original.exists())
        assertTrue(store.remove())          // idempotent
    }

    @Test fun corruptedStoredFilesAreReportedNotTrusted() {
        val (store, d) = newStore()
        store.save(json(), "m.json")
        val f = File(d, "release-manifest.envelope")
        f.writeBytes(f.readBytes().also { it[it.size - 5] = '!'.code.toByte() })      // flip a byte in the JSON
        assertTrue(ManifestStore(d).load() is State.Corrupted)
        f.writeText("garbage")
        assertTrue(ManifestStore(d).load() is State.Corrupted)
        f.writeBytes(ByteArray(0))
        assertTrue(ManifestStore(d).load() is State.Corrupted)
        assertTrue(store.remove())
        assertTrue(ManifestStore(d).load() is State.None)
    }

    @Test fun unicodeFileNamesSurvive() {
        val (store, d) = newStore()
        store.save(json(), "päckage\nmanifest ✓.json")
        assertEquals("päckage\nmanifest ✓.json", (ManifestStore(d).load() as State.Present).stored.fileName)
    }
}
