package com.patronhubdevs.phspm.storage

import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase
import com.patronhubdevs.phv.crypto.KeePassKeyFile
import com.patronhubdevs.phv.crypto.wipe
import com.patronhubdevs.phv.format.AtomicFileWriter
import com.patronhubdevs.phv.format.ExportFailedException
import com.patronhubdevs.phv.format.ExportTarget
import com.patronhubdevs.phv.format.VerifiedExport
import com.patronhubdevs.phv.format.PhvException
import com.patronhubdevs.phv.format.PhvLimits
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.util.UUID

/**
 * Non-sensitive registry of the vault files on this device. Room never holds credentials, keys or anything
 * derived from them: only what is needed to list vaults before one is unlocked.
 */
@Entity(tableName = "vaults")
data class VaultRecord(
    @PrimaryKey val localId: String,
    /** UUID stored (authenticated) inside the vault file. Two imports of the same vault share it. */
    val vaultUuid: String,
    val name: String,
    val createdAt: Long,
    val lastOpenedAt: Long,
    val biometricEnabled: Boolean,
    /** From the authenticated vault header: the vault cannot be opened without its key file. */
    val requiresKeyFile: Boolean = false,
    /** Where the user last picked this vault's key file (a document URI, never the key itself). */
    val keyFileUri: String? = null,
)

@Dao
interface VaultDao {
    @Query("SELECT * FROM vaults ORDER BY lastOpenedAt DESC")
    fun observeAll(): Flow<List<VaultRecord>>

    @Query("SELECT * FROM vaults ORDER BY lastOpenedAt DESC")
    suspend fun all(): List<VaultRecord>

    @Query("SELECT * FROM vaults WHERE localId = :localId")
    suspend fun get(localId: String): VaultRecord?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(record: VaultRecord)

    @Query("DELETE FROM vaults WHERE localId = :localId")
    suspend fun delete(localId: String)
}

@Database(entities = [VaultRecord::class], version = 2, exportSchema = false)
abstract class MetadataDatabase : RoomDatabase() {
    abstract fun vaultDao(): VaultDao

    companion object {
        /** Version 2 adds key-file columns. Existing vaults have no key file. */
        val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE vaults ADD COLUMN requiresKeyFile INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE vaults ADD COLUMN keyFileUri TEXT")
            }
        }
    }
}

/** Encrypted vault files in app-private storage. Every write goes through [AtomicFileWriter]. */
class VaultFileStore(private val directory: File, private val limits: PhvLimits) {

    fun file(localId: String): File {
        UUID.fromString(localId) // local ids are UUIDs; anything else must not become a file name
        return File(directory, "$localId.phvault")
    }

    /** Reads the vault; if the main file is missing but a backup of the previous save exists, reads that. */
    @Throws(IOException::class, PhvException::class)
    fun read(localId: String): ByteArray {
        val main = file(localId)
        val source = if (main.exists()) main else AtomicFileWriter.backupFile(main)
        if (!source.exists()) throw FileNotFoundException("vault file is missing")
        if (source.length() > limits.maxFileSize) throw PhvException.ResourceLimitExceeded("file size")
        return source.readBytes()
    }

    @Throws(IOException::class)
    fun write(localId: String, bytes: ByteArray, verify: (ByteArray) -> Unit) =
        AtomicFileWriter.replace(file(localId), bytes, verify)

    fun exists(localId: String): Boolean = file(localId).exists() || AtomicFileWriter.backupFile(file(localId)).exists()

    fun delete(localId: String) {
        val main = file(localId)
        main.delete()
        AtomicFileWriter.backupFile(main).delete()
        AtomicFileWriter.tempFile(main).delete()
    }
}

/** Storage Access Framework helpers for user-chosen backup locations. */
object SafIo {
    /** Reads at most [maxBytes]; a larger document is rejected without being buffered whole. */
    @Throws(IOException::class, PhvException::class)
    fun read(context: Context, uri: Uri, maxBytes: Long): ByteArray {
        val input = context.contentResolver.openInputStream(uri) ?: throw IOException("cannot open the selected file")
        input.use { stream ->
            val out = ByteArrayOutputStream()
            val buffer = ByteArray(64 * 1024)
            var total = 0L
            while (true) {
                val n = stream.read(buffer)
                if (n < 0) break
                total += n
                if (total > maxBytes) throw PhvException.ResourceLimitExceeded("file size")
                out.write(buffer, 0, n)
            }
            return out.toByteArray()
        }
    }

    /**
     * Writes the encrypted vault to a document the user just created and verifies it by reading it back.
     * If anything fails, the partial document is removed so that no incomplete file is left looking like a backup.
     * @throws ExportFailedException with the reason and whether a partial file could not be removed
     */
    /** Export destination backed by a document the user just created with the system picker. */
    fun target(context: Context, uri: Uri): ExportTarget {
        val resolver = context.contentResolver
        return ExportTarget(
            openOutput = {
                val stream = try {
                    resolver.openOutputStream(uri, "wt")
                } catch (e: IllegalArgumentException) {
                    resolver.openOutputStream(uri, "w")     // provider without truncate mode; read-back still decides
                } catch (e: java.io.FileNotFoundException) {
                    resolver.openOutputStream(uri, "w")
                }
                stream ?: throw IOException("the selected location cannot be written")
            },
            openInput = { resolver.openInputStream(uri) ?: throw IOException("the exported file cannot be read back") },
            discard = { discard(context, uri) },
        )
    }

    /** Writes and byte-verifies only (no content check); used by instrumentation tests. */
    @Throws(ExportFailedException::class)
    fun writeAndVerify(context: Context, uri: Uri, encryptedVault: ByteArray) =
        VerifiedExport.write(encryptedVault, target(context, uri))

    /** Keeps read access to a user-chosen document across restarts, where the provider allows it. */
    fun keepReadPermission(context: Context, uri: Uri) {
        try {
            context.contentResolver.takePersistableUriPermission(uri, android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION)
        } catch (e: SecurityException) {
            // Provider does not offer persistable access; the file must be chosen again after a restart.
        }
    }

    /** Writes a new KeePass XML 2.0 key file to a document the user created, reads it back and checks it. */
    @Throws(IOException::class)
    fun writeKeyFile(context: Context, uri: Uri) {
        val content = KeePassKeyFile.generate()
        try {
            val resolver = context.contentResolver
            (resolver.openOutputStream(uri, "wt") ?: throw IOException("the selected location cannot be written")).use { it.write(content); it.flush() }
            val back = read(context, uri, KeePassKeyFile.MAX_FILE_SIZE.toLong())
            if (!back.contentEquals(content)) throw IOException("the key file could not be verified after writing")
            KeePassKeyFile.key(back).wipe()
            back.wipe()
        } catch (e: Exception) {
            discard(context, uri)
            throw if (e is IOException) e else IOException(e.message ?: "key file write failed", e)
        } finally {
            content.wipe()
        }
    }

    /** File name shown by the document provider, for diagnostics and messages. */
    fun displayName(context: Context, uri: Uri): String? = try {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst() && !c.isNull(0)) c.getString(0) else null
        } ?: uri.lastPathSegment
    } catch (e: Exception) {
        null
    }

    /** Best-effort removal of a document created by the system picker. True when it is gone. */
    fun discard(context: Context, uri: Uri): Boolean = try {
        if (uri.scheme == "file") {
            val file = File(uri.path ?: "")
            !file.exists() || file.delete()
        } else {
            DocumentsContract.deleteDocument(context.contentResolver, uri)
        }
    } catch (e: Exception) {
        false
    }
}

enum class ThemeMode { SYSTEM, LIGHT, DARK }

data class Settings(
    /** Seconds without interaction before the vault locks. 0 = lock as soon as the app leaves the foreground. */
    val autoLockSeconds: Int = 60,
    val clipboardClearSeconds: Int = 30,
    /** Mark copied secrets as sensitive: Android 13+ then hides them from the keyboard/system clipboard history. */
    val clipboardHideFromHistory: Boolean = true,
    val themeMode: ThemeMode = ThemeMode.SYSTEM,
    /** Preselect the last opened vault on the unlock screen. */
    val rememberVault: Boolean = true,
    /** Local id of the last opened vault (not secret; only used while [rememberVault] is on). */
    val lastVaultId: String = "",
)

/** Non-sensitive preferences. */
class SettingsStore(context: Context) {
    private val prefs = context.getSharedPreferences("phspm_settings", Context.MODE_PRIVATE)
    private val _settings = MutableStateFlow(load())
    val settings: StateFlow<Settings> = _settings.asStateFlow()

    private fun load() = Settings(
        autoLockSeconds = prefs.getInt("autoLockSeconds", 60).coerceIn(0, 3600),
        clipboardClearSeconds = prefs.getInt("clipboardClearSeconds", 30).coerceIn(5, 600),
        clipboardHideFromHistory = prefs.getBoolean("clipboardHideFromHistory", true),
        themeMode = ThemeMode.entries.getOrElse(prefs.getInt("themeMode", 0)) { ThemeMode.SYSTEM },
        rememberVault = prefs.getBoolean("rememberVault", true),
        lastVaultId = prefs.getString("lastVaultId", "") ?: "",
    )

    fun update(transform: (Settings) -> Settings) {
        val next = transform(_settings.value)
        prefs.edit()
            .putInt("autoLockSeconds", next.autoLockSeconds)
            .putInt("clipboardClearSeconds", next.clipboardClearSeconds)
            .putBoolean("clipboardHideFromHistory", next.clipboardHideFromHistory)
            .putInt("themeMode", next.themeMode.ordinal)
            .putBoolean("rememberVault", next.rememberVault)
            .putString("lastVaultId", if (next.rememberVault) next.lastVaultId else "")
            .apply()
        _settings.value = next
    }
}
