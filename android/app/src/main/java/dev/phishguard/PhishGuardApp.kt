package dev.phishguard

import android.app.Application
import org.xbill.DNS.config.AndroidResolverConfigProvider

class PhishGuardApp : Application() {
    override fun onCreate() {
        super.onCreate()
        // dnsjava reads the phone's DNS servers through ConnectivityManager.
        AndroidResolverConfigProvider.setContext(this)
    }
}
