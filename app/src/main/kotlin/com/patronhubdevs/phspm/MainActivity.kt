package com.patronhubdevs.phspm

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.fragment.app.FragmentActivity
import com.patronhubdevs.phspm.ui.PhspmRoot

class MainActivity : FragmentActivity() {
    private val viewModel: MainViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Blocks screenshots, screen recording and the recent-apps thumbnail for every screen of the app.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        setContent { PhspmRoot(viewModel) }
    }

    override fun onStart() {
        super.onStart()
        container.autoLock.onActivityStarted()
    }

    override fun onStop() {
        super.onStop()
        if (!isChangingConfigurations) container.autoLock.onActivityStopped()
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        container.autoLock.onUserInteraction()
    }
}
