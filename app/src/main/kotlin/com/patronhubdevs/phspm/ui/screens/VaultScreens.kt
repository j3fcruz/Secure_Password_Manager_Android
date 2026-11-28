package com.patronhubdevs.phspm.ui.screens

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Star
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.navigation.NavHostController
import com.patronhubdevs.phspm.MainViewModel
import com.patronhubdevs.phspm.core.GeneratorOptions
import com.patronhubdevs.phspm.data.CustomField
import com.patronhubdevs.phspm.data.Entry
import com.patronhubdevs.phspm.data.Group
import com.patronhubdevs.phspm.data.SearchFilter
import com.patronhubdevs.phspm.data.UrlUtil
import com.patronhubdevs.phspm.data.VaultDocument
import com.patronhubdevs.phspm.data.VaultOps
import com.patronhubdevs.phspm.security.SessionState
import com.patronhubdevs.phspm.ui.Gap
import com.patronhubdevs.phspm.ui.LabeledValue
import com.patronhubdevs.phspm.ui.PlainField
import com.patronhubdevs.phspm.ui.Routes
import com.patronhubdevs.phspm.ui.Screen
import com.patronhubdevs.phspm.ui.SecretField
import com.patronhubdevs.phspm.ui.SectionCard
import com.patronhubdevs.phspm.ui.StrengthMeter
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeParseException
import java.util.UUID

private fun parseUuid(text: String?): UUID? = try {
    if (text == null) null else UUID.fromString(text)
} catch (e: IllegalArgumentException) {
    null
}

private fun formatDate(millis: Long): String =
    Instant.ofEpochMilli(millis).atZone(ZoneId.systemDefault()).toLocalDate().toString()

private fun formatDateTime(millis: Long): String =
    Instant.ofEpochMilli(millis).atZone(ZoneId.systemDefault()).toLocalDateTime().withNano(0).toString().replace('T', ' ')

/** Groups as (group, depth) in tree order. */
private fun groupTree(doc: VaultDocument): List<Pair<Group, Int>> {
    val result = ArrayList<Pair<Group, Int>>()
    fun walk(parent: UUID?, depth: Int) {
        if (depth > doc.groups.size) return
        doc.groups.filter { it.parentId == parent }.sortedBy { it.name.lowercase() }.forEach {
            result.add(it to depth)
            walk(it.id, depth + 1)
        }
    }
    walk(null, 0)
    return result
}

@Composable
private fun EntryRow(doc: VaultDocument, entry: Entry, onClick: () -> Unit) {
    val now = System.currentTimeMillis()
    SectionCard {
        Row(Modifier.fillMaxWidth().clickable(onClick = onClick), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(entry.title.ifBlank { "(untitled)" }, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                val subtitle = listOf(entry.username.ifBlank { entry.email }, UrlUtil.host(entry.url) ?: "").filter { it.isNotBlank() }.joinToString("  ·  ")
                if (subtitle.isNotEmpty()) Text(subtitle, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                val path = VaultOps.groupPath(doc, entry.groupId)
                if (path.isNotEmpty()) Text(path, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                if (VaultOps.isExpired(entry, now)) Text("Expired", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.error)
            }
            if (entry.favorite) Icon(Icons.Filled.Star, contentDescription = "Favorite", tint = MaterialTheme.colorScheme.secondary)
        }
    }
}

@Composable
fun DashboardScreen(viewModel: MainViewModel, session: SessionState.Unlocked, nav: NavHostController) {
    val busy by viewModel.busy.collectAsState()
    val settings by viewModel.settings.collectAsState()
    val doc = session.document
    val now = System.currentTimeMillis()
    val duplicates = remember(doc) { VaultOps.findDuplicates(doc) }
    BackupCodesPrompt(viewModel, session)
    Screen(
        title = doc.name,
        busy = busy,
        actions = {
            IconButton(onClick = { nav.navigate(Routes.SEARCH) }) { Icon(Icons.Filled.Search, contentDescription = "Search") }
            IconButton(onClick = { nav.navigate(Routes.SETTINGS) }) { Icon(Icons.Filled.Settings, contentDescription = "Settings") }
            IconButton(onClick = { viewModel.lock() }) { Icon(Icons.Filled.Lock, contentDescription = "Lock vault now") }
        },
        floatingActionButton = {
            FloatingActionButton(onClick = { nav.navigate(Routes.ADD) }) { Icon(Icons.Filled.Add, contentDescription = "Add credential") }
        },
    ) {
        SectionCard("Security status") {
            Text("Vault unlocked · encrypted on disk with AES-256-GCM", color = MaterialTheme.colorScheme.tertiary)
            Text(
                if (settings.autoLockSeconds == 0) "Locks when you leave the app or the screen turns off"
                else "Locks after ${settings.autoLockSeconds} s without interaction, and when the screen turns off",
                style = MaterialTheme.typography.bodySmall,
            )
            Text(
                if (session.record.biometricEnabled) "Biometric unlock: on (this device only)" else "Biometric unlock: off",
                style = MaterialTheme.typography.bodySmall,
            )
            val expired = doc.entries.count { VaultOps.isExpired(it, now) }
            if (expired > 0) {
                TextButton(onClick = { nav.navigate(Routes.list("expired")) }) { Text("$expired credential(s) past their expiry date") }
            }
            if (duplicates.reusedPassword.isNotEmpty()) {
                Text("${duplicates.reusedPassword.sumOf { it.size }} credentials share a password with another entry", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            }
            if (duplicates.sameAccount.isNotEmpty()) {
                TextButton(onClick = { nav.navigate(Routes.list("duplicates")) }) { Text("${duplicates.sameAccount.size} possible duplicate account(s)") }
            }
        }
        SectionCard("Vault") {
            NavRow("All credentials", "${doc.entries.size}") { nav.navigate(Routes.list("all")) }
            HorizontalDivider()
            NavRow("Favorites", "${doc.entries.count { it.favorite }}") { nav.navigate(Routes.list("favorites")) }
            HorizontalDivider()
            NavRow("Groups", "${doc.groups.size}") { nav.navigate(Routes.GROUPS) }
            HorizontalDivider()
            NavRow("Search", "") { nav.navigate(Routes.SEARCH) }
        }
        SectionCard("Tools") {
            NavRow("Password generator", "") { nav.navigate(Routes.GENERATOR) }
            HorizontalDivider()
            NavRow("Export encrypted backup", "") { nav.navigate(Routes.EXPORT) }
            HorizontalDivider()
            NavRow("Autofill setup", "") { nav.navigate(Routes.AUTOFILL) }
            HorizontalDivider()
            NavRow("Security settings", "") { nav.navigate(Routes.SECURITY) }
        }
        Gap(64)
    }
}

@Composable
private fun NavRow(label: String, value: String, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(label, Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge)
        Text(value, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

/** [filter] is "all", "favorites", "expired", "duplicates" or "group:<uuid>". */
@Composable
fun CredentialListScreen(viewModel: MainViewModel, session: SessionState.Unlocked, filter: String, nav: NavHostController) {
    val busy by viewModel.busy.collectAsState()
    val doc = session.document
    val now = System.currentTimeMillis()
    val groupId = if (filter.startsWith("group:")) parseUuid(filter.removePrefix("group:")) else null
    val title = when {
        filter == "favorites" -> "Favorites"
        filter == "expired" -> "Expired credentials"
        filter == "duplicates" -> "Possible duplicates"
        groupId != null -> VaultOps.groupPath(doc, groupId).ifEmpty { "Group" }
        else -> "All credentials"
    }
    val entries = remember(doc, filter) {
        when {
            filter == "duplicates" -> VaultOps.findDuplicates(doc).sameAccount.flatten()
            else -> VaultOps.search(doc, SearchFilter(favoritesOnly = filter == "favorites", expiredOnly = filter == "expired", groupId = groupId), now)
        }
    }
    Screen(
        title = title,
        onBack = { nav.popBackStack() },
        busy = busy,
        actions = { IconButton(onClick = { nav.navigate(Routes.SEARCH) }) { Icon(Icons.Filled.Search, contentDescription = "Search") } },
        floatingActionButton = {
            FloatingActionButton(onClick = { nav.navigate(Routes.ADD) }) { Icon(Icons.Filled.Add, contentDescription = "Add credential") }
        },
    ) {
        if (entries.isEmpty()) Text("Nothing here yet.", color = MaterialTheme.colorScheme.onSurfaceVariant)
        entries.forEach { e -> EntryRow(doc, e) { nav.navigate(Routes.details(e.id.toString())) } }
        Gap(64)
    }
}

@Composable
fun SearchScreen(session: SessionState.Unlocked, nav: NavHostController) {
    val doc = session.document
    var query by remember { mutableStateOf("") }
    var favoritesOnly by remember { mutableStateOf(false) }
    var expiredOnly by remember { mutableStateOf(false) }
    var tag by remember { mutableStateOf<String?>(null) }
    var tagMenu by remember { mutableStateOf(false) }
    val tags = remember(doc) { VaultOps.allTags(doc) }
    val results = remember(doc, query, favoritesOnly, expiredOnly, tag) {
        VaultOps.search(doc, SearchFilter(query, favoritesOnly, null, tag, expiredOnly), System.currentTimeMillis())
    }
    Screen(title = "Search", onBack = { nav.popBackStack() }) {
        PlainField(query, { query = it }, "Search title, username, site, notes, tags")
        Row(verticalAlignment = Alignment.CenterVertically) {
            Checkbox(favoritesOnly, { favoritesOnly = it }); Text("Favorites")
            Checkbox(expiredOnly, { expiredOnly = it }); Text("Expired")
        }
        if (tags.isNotEmpty()) {
            Column {
                OutlinedButton(onClick = { tagMenu = true }) { Text(if (tag == null) "Any tag" else "Tag: $tag") }
                DropdownMenu(expanded = tagMenu, onDismissRequest = { tagMenu = false }) {
                    DropdownMenuItem(text = { Text("Any tag") }, onClick = { tag = null; tagMenu = false })
                    tags.forEach { t -> DropdownMenuItem(text = { Text(t) }, onClick = { tag = t; tagMenu = false }) }
                }
            }
        }
        Text("${results.size} result(s). Passwords and protected fields are never searched.", style = MaterialTheme.typography.bodySmall)
        results.forEach { e -> EntryRow(doc, e) { nav.navigate(Routes.details(e.id.toString())) } }
    }
}

@Composable
fun CredentialDetailsScreen(viewModel: MainViewModel, session: SessionState.Unlocked, id: String, nav: NavHostController) {
    val busy by viewModel.busy.collectAsState()
    val context = LocalContext.current
    val doc = session.document
    val entry = doc.entries.firstOrNull { it.id == parseUuid(id) }
    if (entry == null) {
        Screen(title = "Credential", onBack = { nav.popBackStack() }) { Text("This credential no longer exists.") }
        return
    }
    var showPassword by remember(entry.id) { mutableStateOf(false) }
    var confirmDelete by remember { mutableStateOf(false) }
    val revealed = remember(entry.id) { mutableStateListOf<Int>() }

    Screen(
        title = entry.title.ifBlank { "(untitled)" },
        onBack = { nav.popBackStack() },
        busy = busy,
        actions = {
            IconButton(onClick = { viewModel.setFavorite(entry.id, !entry.favorite) }) {
                Icon(Icons.Filled.Star, contentDescription = if (entry.favorite) "Remove from favorites" else "Add to favorites",
                    tint = if (entry.favorite) MaterialTheme.colorScheme.secondaryContainer else MaterialTheme.colorScheme.onPrimary.copy(alpha = 0.4f))
            }
            IconButton(onClick = { nav.navigate(Routes.edit(entry.id.toString())) }) { Icon(Icons.Filled.Edit, contentDescription = "Edit") }
            IconButton(onClick = { confirmDelete = true }) { Icon(Icons.Filled.Delete, contentDescription = "Delete") }
        },
    ) {
        SectionCard {
            if (entry.username.isNotEmpty()) {
                LabeledValue("Username", entry.username) { TextButton(onClick = { viewModel.copySecret(entry.username, "Username") }) { Text("Copy") } }
            }
            if (entry.email.isNotEmpty()) {
                LabeledValue("Email", entry.email) { TextButton(onClick = { viewModel.copySecret(entry.email, "Email") }) { Text("Copy") } }
            }
            LabeledValue("Password", if (showPassword) entry.password else "•".repeat(entry.password.length.coerceIn(0, 12))) {
                TextButton(onClick = { showPassword = !showPassword }) { Text(if (showPassword) "Hide" else "Show") }
                TextButton(onClick = { viewModel.copySecret(entry.password, "Password") }, enabled = entry.password.isNotEmpty()) { Text("Copy") }
            }
            if (entry.url.isNotEmpty()) {
                val openable = UrlUtil.openableUrl(entry.url)
                LabeledValue("Website", entry.url) {
                    TextButton(
                        enabled = openable != null,
                        onClick = {
                            if (openable != null) {
                                try {
                                    context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(openable)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                                } catch (e: ActivityNotFoundException) {
                                    viewModel.showMessage("No app can open this address.")
                                }
                            }
                        },
                    ) { Text("Open") }
                }
            }
        }
        SectionCard("Details") {
            val path = VaultOps.groupPath(doc, entry.groupId)
            if (path.isNotEmpty()) LabeledValue("Group", path)
            if (entry.category.isNotEmpty()) LabeledValue("Category", entry.category)
            if (entry.tags.isNotEmpty()) LabeledValue("Tags", entry.tags.joinToString(", "))
            entry.expiresAt?.let {
                LabeledValue("Expires", formatDate(it) + if (VaultOps.isExpired(entry, System.currentTimeMillis())) "  (expired)" else "")
            }
            if (entry.androidPackages.isNotEmpty()) LabeledValue("Autofill apps", entry.androidPackages.joinToString(", "))
            LabeledValue("Created", formatDateTime(entry.createdAt))
            LabeledValue("Last modified", formatDateTime(entry.modifiedAt))
        }
        if (entry.notes.isNotEmpty()) SectionCard("Notes") { Text(entry.notes) }
        if (entry.customFields.isNotEmpty()) {
            SectionCard("Custom fields") {
                entry.customFields.forEachIndexed { i, f ->
                    val hidden = f.protected && i !in revealed
                    LabeledValue(f.name, if (hidden) "••••••" else f.value) {
                        if (f.protected) TextButton(onClick = { if (i in revealed) revealed.remove(i) else revealed.add(i) }) { Text(if (hidden) "Show" else "Hide") }
                        TextButton(onClick = { viewModel.copySecret(f.value, f.name) }) { Text("Copy") }
                    }
                }
            }
        }
        if (entry.history.isNotEmpty()) {
            SectionCard("History (${entry.history.size})") {
                Text("Earlier versions of this credential. Restoring one keeps the current version in the history.", style = MaterialTheme.typography.bodySmall)
                entry.history.indices.reversed().forEach { i ->
                    val h = entry.history[i]
                    LabeledValue(formatDateTime(h.modifiedAt), h.title.ifBlank { "(untitled)" } + "  ·  " + h.username) {
                        TextButton(onClick = { viewModel.copySecret(h.password, "Old password") }) { Text("Copy pw") }
                        TextButton(onClick = { viewModel.restoreHistory(entry.id, i) }) { Text("Restore") }
                    }
                }
            }
        }
    }
    if (confirmDelete) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            title = { Text("Delete credential?") },
            text = { Text("\"${entry.title}\" and its history are removed from the vault when the save succeeds. This cannot be undone inside the app.") },
            confirmButton = {
                TextButton(onClick = { confirmDelete = false; viewModel.deleteEntry(entry.id) { nav.popBackStack() } }) { Text("Delete") }
            },
            dismissButton = { TextButton(onClick = { confirmDelete = false }) { Text("Cancel") } },
        )
    }
}

/** Add (when [id] is null) or edit a credential. */
@Composable
fun EditCredentialScreen(viewModel: MainViewModel, session: SessionState.Unlocked, id: String?, nav: NavHostController) {
    val busy by viewModel.busy.collectAsState()
    val doc = session.document
    val existing = remember(id) { doc.entries.firstOrNull { it.id == parseUuid(id) } }
    if (id != null && existing == null) {
        Screen(title = "Edit credential", onBack = { nav.popBackStack() }) { Text("This credential no longer exists.") }
        return
    }
    var title by remember { mutableStateOf(existing?.title ?: "") }
    var username by remember { mutableStateOf(existing?.username ?: "") }
    var password by remember { mutableStateOf(existing?.password ?: "") }
    var url by remember { mutableStateOf(existing?.url ?: "") }
    var email by remember { mutableStateOf(existing?.email ?: "") }
    var notes by remember { mutableStateOf(existing?.notes ?: "") }
    var category by remember { mutableStateOf(existing?.category ?: "") }
    var tags by remember { mutableStateOf(existing?.tags?.joinToString(", ") ?: "") }
    var packages by remember { mutableStateOf(existing?.androidPackages?.joinToString(", ") ?: "") }
    var expires by remember { mutableStateOf(existing?.expiresAt?.let { formatDate(it) } ?: "") }
    var favorite by remember { mutableStateOf(existing?.favorite ?: false) }
    var groupId by remember { mutableStateOf(existing?.groupId) }
    var groupMenu by remember { mutableStateOf(false) }
    val fields = remember { mutableStateListOf<CustomField>().apply { addAll(existing?.customFields ?: emptyList()) } }

    val expiryMillis: Long? = if (expires.isBlank()) null else try {
        LocalDate.parse(expires.trim()).atStartOfDay(ZoneId.systemDefault()).toInstant().toEpochMilli()
    } catch (e: DateTimeParseException) {
        -1L
    }
    val expiryInvalid = expiryMillis == -1L

    Screen(title = if (existing == null) "Add credential" else "Edit credential", onBack = { nav.popBackStack() }, busy = busy) {
        PlainField(title, { title = it }, "Title")
        PlainField(username, { username = it }, "Username")
        SecretField(password, { password = it }, "Password")
        if (password.isNotEmpty()) StrengthMeter(password)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = { viewModel.generatePassword(GeneratorOptions())?.let { password = it } }) { Text("Generate password") }
            TextButton(onClick = { nav.navigate(Routes.GENERATOR) }) { Text("Generator options") }
        }
        PlainField(url, { url = it }, "Website URL", keyboardType = KeyboardType.Uri)
        PlainField(email, { email = it }, "Email", keyboardType = KeyboardType.Email)
        PlainField(notes, { notes = it }, "Notes", singleLine = false)
        PlainField(category, { category = it }, "Category")
        Column {
            OutlinedButton(onClick = { groupMenu = true }) { Text("Group: " + (VaultOps.groupPath(doc, groupId).ifEmpty { "(none)" })) }
            DropdownMenu(expanded = groupMenu, onDismissRequest = { groupMenu = false }) {
                DropdownMenuItem(text = { Text("(none)") }, onClick = { groupId = null; groupMenu = false })
                groupTree(doc).forEach { (g, depth) ->
                    DropdownMenuItem(text = { Text("  ".repeat(depth) + g.name) }, onClick = { groupId = g.id; groupMenu = false })
                }
            }
        }
        PlainField(tags, { tags = it }, "Tags (comma separated)")
        PlainField(expires, { expires = it }, "Expiry date (YYYY-MM-DD, optional)", isError = expiryInvalid, supportingText = if (expiryInvalid) "Use the form 2027-01-31." else null)
        PlainField(packages, { packages = it }, "Android app ids for autofill (comma separated)", supportingText = "Example: com.example.app. Websites are matched by the URL above.")
        Row(verticalAlignment = Alignment.CenterVertically) { Checkbox(favorite, { favorite = it }); Text("Favorite") }

        SectionCard("Custom fields") {
            fields.forEachIndexed { i, f ->
                PlainField(f.name, { fields[i] = fields[i].copy(name = it) }, "Field name")
                if (f.protected) SecretField(f.value, { fields[i] = fields[i].copy(value = it) }, "Value")
                else PlainField(f.value, { fields[i] = fields[i].copy(value = it) }, "Value")
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(f.protected, { fields[i] = fields[i].copy(protected = it) }); Text("Protected (hidden)", Modifier.weight(1f))
                    TextButton(onClick = { fields.removeAt(i) }) { Text("Remove") }
                }
                HorizontalDivider()
            }
            TextButton(onClick = { fields.add(CustomField("", "", false)) }) { Text("Add custom field") }
        }

        Button(
            enabled = !busy && title.isNotBlank() && !expiryInvalid,
            modifier = Modifier.fillMaxWidth(),
            onClick = {
                fun split(text: String) = text.split(',').map { it.trim() }.filter { it.isNotEmpty() }.distinct()
                val entry = (existing ?: Entry(id = UUID.randomUUID(), title = "", createdAt = 0, modifiedAt = 0)).copy(
                    title = title.trim(), username = username.trim(), password = password, url = url.trim(), email = email.trim(),
                    notes = notes, category = category.trim(), groupId = groupId, tags = split(tags),
                    customFields = fields.filter { it.name.isNotBlank() }.map { it.copy(name = it.name.trim()) },
                    expiresAt = expiryMillis, favorite = favorite, androidPackages = split(packages),
                )
                viewModel.saveEntry(entry) { nav.popBackStack() }
            },
        ) { Text(if (busy) "Saving…" else "Save") }
        Gap(24)
    }
}

@Composable
fun GroupsScreen(viewModel: MainViewModel, session: SessionState.Unlocked, nav: NavHostController) {
    val busy by viewModel.busy.collectAsState()
    val doc = session.document
    var newName by remember { mutableStateOf("") }
    var newParent by remember { mutableStateOf<UUID?>(null) }
    var parentMenu by remember { mutableStateOf(false) }
    var renaming by remember { mutableStateOf<Group?>(null) }
    var renameText by remember { mutableStateOf("") }
    var deleting by remember { mutableStateOf<Group?>(null) }
    val tree = remember(doc) { groupTree(doc) }

    Screen(title = "Groups", onBack = { nav.popBackStack() }, busy = busy) {
        SectionCard("New group") {
            PlainField(newName, { newName = it.take(80) }, "Group name")
            Column {
                OutlinedButton(onClick = { parentMenu = true }) { Text("Inside: " + (VaultOps.groupPath(doc, newParent).ifEmpty { "(top level)" })) }
                DropdownMenu(expanded = parentMenu, onDismissRequest = { parentMenu = false }) {
                    DropdownMenuItem(text = { Text("(top level)") }, onClick = { newParent = null; parentMenu = false })
                    tree.forEach { (g, depth) ->
                        DropdownMenuItem(text = { Text("  ".repeat(depth) + g.name) }, onClick = { newParent = g.id; parentMenu = false })
                    }
                }
            }
            Button(enabled = !busy && newName.isNotBlank(), onClick = { viewModel.addGroup(newName, newParent); newName = "" }) { Text("Add group") }
        }
        if (tree.isEmpty()) Text("No groups yet.", color = MaterialTheme.colorScheme.onSurfaceVariant)
        tree.forEach { (g, depth) ->
            val count = doc.entries.count { it.groupId == g.id }
            SectionCard {
                Row(Modifier.fillMaxWidth().padding(start = (depth * 16).dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f).clickable { nav.navigate(Routes.list("group:${g.id}")) }) {
                        Text(g.name, style = MaterialTheme.typography.titleMedium)
                        Text("$count credential(s) directly in this group", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    IconButton(onClick = { renaming = g; renameText = g.name }) { Icon(Icons.Filled.Edit, contentDescription = "Rename group") }
                    IconButton(onClick = { deleting = g }) { Icon(Icons.Filled.Delete, contentDescription = "Delete group") }
                }
            }
        }
    }
    renaming?.let { g ->
        AlertDialog(
            onDismissRequest = { renaming = null },
            title = { Text("Rename group") },
            text = { PlainField(renameText, { renameText = it.take(80) }, "Group name") },
            confirmButton = { TextButton(enabled = renameText.isNotBlank(), onClick = { viewModel.renameGroup(g.id, renameText); renaming = null }) { Text("Rename") } },
            dismissButton = { TextButton(onClick = { renaming = null }) { Text("Cancel") } },
        )
    }
    deleting?.let { g ->
        AlertDialog(
            onDismissRequest = { deleting = null },
            title = { Text("Delete group \"${g.name}\"?") },
            text = { Text("Credentials and subgroups inside it are not deleted; they move up one level.") },
            confirmButton = { TextButton(onClick = { viewModel.deleteGroup(g.id); deleting = null }) { Text("Delete group") } },
            dismissButton = { TextButton(onClick = { deleting = null }) { Text("Cancel") } },
        )
    }
}
