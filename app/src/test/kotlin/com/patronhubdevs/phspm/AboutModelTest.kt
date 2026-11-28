package com.patronhubdevs.phspm

import com.patronhubdevs.phspm.about.AboutLinks
import com.patronhubdevs.phspm.about.Changelog
import com.patronhubdevs.phspm.about.PublisherIdentity
import com.patronhubdevs.phspm.about.ReleaseNotes
import com.patronhubdevs.phspm.about.technologyInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** PatronHubDevs Android About Signature, standard 1.1: identity, links, changelog mapping, conditional entries. */
class AboutModelTest {
    @Test fun publisherIdentityIsExact() {
        assertEquals("PatronHubDevs IT Services", PublisherIdentity.NAME)
        assertEquals("https://patronhubdevs.com", PublisherIdentity.WEBSITE_URL)
        assertEquals("Official Website", PublisherIdentity.WEBSITE_LABEL)
        assertEquals("Official Product Website", PublisherIdentity.PRODUCT_WEBSITE_LABEL)
        assertTrue(AboutLinks.isSafeHttps(PublisherIdentity.WEBSITE_URL))
    }

    @Test fun copyrightUsesSuppliedYearAndPublisher() {
        assertEquals("© 2031 PatronHubDevs IT Services. All rights reserved.", PublisherIdentity.copyright(2031))
        val current = java.util.Calendar.getInstance().get(java.util.Calendar.YEAR)
        assertTrue(PublisherIdentity.copyright().contains(" $current "))
    }

    @Test fun onlyHttpsLinksAreSafe() {
        assertFalse(AboutLinks.isSafeHttps(null))
        assertFalse(AboutLinks.isSafeHttps(""))
        assertFalse(AboutLinks.isSafeHttps("http://patronhubdevs.com"))
        assertFalse(AboutLinks.isSafeHttps("javascript:alert(1)"))
        assertFalse(AboutLinks.isSafeHttps("intent://x#Intent;end"))
        assertFalse(AboutLinks.isSafeHttps("https://user:pw@patronhubdevs.com"))
        assertFalse(AboutLinks.isSafeHttps("https://"))
    }

    @Test fun productWebsiteIsOmittedUnlessAssignedAndVerified() {
        assertNull(AboutLinks.verifiedProductWebsite(null))
        assertNull(AboutLinks.verifiedProductWebsite(""))
        assertNull(AboutLinks.verifiedProductWebsite("   "))
        assertNull(AboutLinks.verifiedProductWebsite("http://pm.patronhubdevs.com"))
        assertNull(AboutLinks.verifiedProductWebsite("https://example.com"))
        assertNull(AboutLinks.verifiedProductWebsite("https://patronhubdevs.com.evil.example"))
        assertNull(AboutLinks.verifiedProductWebsite("https://evilpatronhubdevs.com"))
        assertEquals("https://pm.patronhubdevs.com", AboutLinks.verifiedProductWebsite(" https://pm.patronhubdevs.com "))
    }

    @Test fun shippedBuildDoesNotInventAProductWebsite() {
        // No product website has been assigned for this app; BuildConfig must stay empty until one is verified.
        assertEquals("", BuildConfig.PRODUCT_WEBSITE)
        assertNull(AboutLinks.verifiedProductWebsite(BuildConfig.PRODUCT_WEBSITE))
    }

    @Test fun installedVersionHasItsOwnChangelogEntry() {
        val notes = Changelog.forVersion(BuildConfig.VERSION_NAME)
        assertNotNull("Add a Changelog entry for ${BuildConfig.VERSION_NAME}", notes)
        assertEquals(BuildConfig.VERSION_NAME, notes!!.version)
        assertTrue(notes.sections().isNotEmpty())
    }

    @Test fun changelogLookupIsExactAndNeverFallsBack() {
        assertNull(Changelog.forVersion("9.9.9"))
        assertNull(Changelog.forVersion("1.1"))
        assertNull(Changelog.forVersion(null))
        assertEquals("1.0.0", Changelog.forVersion("1.0.0")!!.version)
    }

    @Test fun changelogVersionsAreUnique() {
        val versions = Changelog.entries.map { it.version }
        assertEquals(versions.size, versions.toSet().size)
    }

    @Test fun emptyCategoriesAreNotShown() {
        val sections = ReleaseNotes("0.0.1", bugFixes = listOf("x")).sections()
        assertEquals(listOf("Bug fixes"), sections.map { it.first })
    }

    @Test fun technologyHasNoLibVlcAndReportsRuntimeBouncyCastle() {
        val tech = technologyInfo()
        assertTrue(tech.none { it.first.contains("VLC", ignoreCase = true) })
        val bc = tech.firstOrNull { it.first.startsWith("Bouncy Castle") }
        assertNotNull("Bouncy Castle is on the runtime classpath", bc)
        assertTrue(bc!!.second.matches(Regex("""\d+\.\d+.*""")))
    }

    @Test fun technologyOmitsBouncyCastleWhenVersionUnknown() {
        assertTrue(technologyInfo(bouncyCastleVersion = null).none { it.first.startsWith("Bouncy Castle") })
    }
}
