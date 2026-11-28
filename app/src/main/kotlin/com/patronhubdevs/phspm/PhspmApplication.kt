package com.patronhubdevs.phspm

import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.util.Log
import androidx.core.content.ContextCompat
import androidx.room.Room
import com.patronhubdevs.phspm.security.AutoLockManager
import com.patronhubdevs.phspm.security.BiometricKeyStore
import com.patronhubdevs.phspm.security.RecoveryCodes
import com.patronhubdevs.phspm.security.createPinVault
import com.patronhubdevs.phspm.security.createQuickUnlockGate
import com.patronhubdevs.phspm.security.ClipboardHelper
import com.patronhubdevs.phspm.security.Diag
import com.patronhubdevs.phspm.security.VaultSession
import com.patronhubdevs.phspm.security.deviceLimits
import com.patronhubdevs.phspm.storage.MetadataDatabase
import com.patronhubdevs.phspm.storage.SettingsStore
import com.patronhubdevs.phspm.storage.VaultFileStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import java.io.File

/** Manual dependency container; one instance per process. */
class AppContainer(context: Context) {
    val appContext: Context = context.applicationContext
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    val limits = deviceLimits(appContext)
    val settings = SettingsStore(appContext)
    val database: MetadataDatabase =
        Room.databaseBuilder(appContext, MetadataDatabase::class.java, "phspm_metadata.db")
            .addMigrations(MetadataDatabase.MIGRATION_1_2)
            .build()
    val registry = database.vaultDao()
    val fileStore = VaultFileStore(File(appContext.filesDir, "vaults"), limits)
    val session = VaultSession(fileStore, registry, limits)
    val biometrics = BiometricKeyStore(appContext)
    val pins = createPinVault(appContext)
    val quickGate = createQuickUnlockGate(appContext)
    val recovery = RecoveryCodes(File(appContext.filesDir, "recovery"))
    val clipboard = ClipboardHelper(appContext, settings)
    val autoLock = AutoLockManager(session, settings, clipboard, scope)
}

class PhspmApplication : Application() {
    lateinit var container: AppContainer
        private set

    override fun onCreate() {
        super.onCreate()
        Diag.sink = { line -> Log.i(Diag.TAG, line) }
        container = AppContainer(this)
        val screenOff = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                if (intent.action == Intent.ACTION_SCREEN_OFF) container.autoLock.onScreenOff()
            }
        }
        ContextCompat.registerReceiver(this, screenOff, IntentFilter(Intent.ACTION_SCREEN_OFF), ContextCompat.RECEIVER_NOT_EXPORTED)
    }
}

val Context.container: AppContainer get() = (applicationContext as PhspmApplication).container
