package org.rouyashiki.yukisu.ui.screen

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import org.json.JSONArray
import org.json.JSONObject
import org.rouyashiki.yukisu.R
import org.rouyashiki.yukisu.data.susfs.SusfsInputs
import org.rouyashiki.yukisu.data.susfs.SusfsStatus
import org.rouyashiki.yukisu.ui.component.YukiAlertDialog
import org.rouyashiki.yukisu.ui.component.YukiOutlinedTextField
import org.rouyashiki.yukisu.ui.component.YukiModalBottomSheet
import org.rouyashiki.yukisu.ui.viewmodel.SusfsViewModel

private fun ruleTitleRes(kind: String): Int = when (kind) {
    "path" -> R.string.susfs_path_rules
    "map" -> R.string.susfs_map_rules
    "kstat" -> R.string.susfs_kstat_rules
    else -> R.string.susfs_redirect_rules
}

private fun ruleHintRes(kind: String): Int = when (kind) {
    "path" -> R.string.susfs_path_hint
    "map" -> R.string.susfs_map_hint
    "kstat" -> R.string.susfs_kstat_hint
    else -> R.string.susfs_redirect_hint
}

private fun capabilityFor(kind: String, status: SusfsStatus): Boolean = when (kind) {
    "path" -> status.capabilities.path
    "map" -> status.capabilities.map
    "kstat" -> status.capabilities.dynamicKstat
    else -> status.capabilities.redirect
}

@Composable
internal fun SusfsRuleSection(
    kind: String,
    config: JSONObject?,
    status: SusfsStatus,
    writable: Boolean,
    vm: SusfsViewModel,
) {
    var editing by remember { mutableStateOf<JSONObject?>(null) }
    var editingNew by remember { mutableStateOf(false) }
    var batchAdding by remember { mutableStateOf(false) }
    var addingApp by remember { mutableStateOf(false) }
    var deleting by remember { mutableStateOf<JSONObject?>(null) }

    val supported = capabilityFor(kind, status)
    val rules = config?.optJSONArray("rules") ?: JSONArray()
    val entries = (0 until rules.length()).map { rules.getJSONObject(it) }.filter {
        val t = it.optString("type")
        t == kind || (kind == "kstat" && t == "static_kstat")
    }

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        SectionTitle(stringResource(ruleTitleRes(kind)))

        ListItem(
            enabled = writable && supported,
            onClick = { editing = null; editingNew = true },
            leadingContent = { Icon(Icons.Rounded.Add, null) },
            headlineContent = { Text(stringResource(R.string.susfs_add_rule)) },
            supportingContent = {
                Text(susfsDisabledReason(status, supported, writable) ?: stringResource(ruleHintRes(kind)))
            },
        )

        if (kind == "path") {
            ListItem(
                enabled = writable && supported,
                onClick = { addingApp = true },
                leadingContent = { Icon(Icons.Rounded.Apps, null) },
                headlineContent = { Text(stringResource(R.string.susfs_app_path_add)) },
                supportingContent = { Text(stringResource(R.string.susfs_app_path_hint)) },
            )
        }

        if (kind != "kstat") {
            ListItem(
                enabled = writable && supported,
                onClick = { batchAdding = true },
                leadingContent = { Icon(Icons.AutoMirrored.Rounded.PlaylistAdd, null) },
                headlineContent = { Text(stringResource(R.string.susfs_batch_add)) },
                supportingContent = {
                    Text(
                        susfsDisabledReason(status, supported, writable) ?: stringResource(
                            if (kind == "redirect") R.string.susfs_batch_redirect_hint
                            else R.string.susfs_batch_hint,
                        ),
                    )
                },
            )
        }

        if (entries.isEmpty()) {
            ListItem(headlineContent = { Text(stringResource(R.string.susfs_empty)) })
        }

        entries.forEach { rule ->
            val identity = SusfsInputs.ruleIdentity(rule)
            ListItem(
                enabled = writable && supported,
                onClick = { editing = rule; editingNew = false },
                headlineContent = { Text(rule.optString("path")) },
                supportingContent = { Text(ruleSummary(kind, rule)) },
                trailingContent = {
                    TextButton(enabled = writable, onClick = { deleting = rule }) {
                        Text(stringResource(R.string.susfs_remove))
                    }
                },
            )
        }

        if (entries.isNotEmpty()) {
            Text(
                stringResource(R.string.susfs_removal_hint),
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(horizontal = 16.dp),
            )
        }
    }

    if (editingNew || editing != null) {
        SusfsRuleEditor(
            kind = kind,
            original = editing,
            status = status,
            writable = writable && supported,
            onDismiss = { editing = null; editingNew = false },
            onSave = { replacement ->
                vm.change { SusfsInputs.replaceRule(it, editing?.toString(), replacement) }
                editing = null; editingNew = false
            },
        )
    }

    if (batchAdding) {
        SusfsBatchDialog(
            kind = kind,
            schemes = status.capabilities.redirectUidSchemes.toSet(),
            writable = writable && supported,
            onDismiss = { batchAdding = false },
            onSave = { additions ->
                vm.change { SusfsInputs.addRules(it, additions) }
                batchAdding = false
            },
        )
    }

    if (addingApp) {
        SusfsAppPathPicker(
            config = config,
            writable = writable && supported,
            vm = vm,
            onDismiss = { addingApp = false },
            onSave = { additions ->
                vm.change { SusfsInputs.addRules(it, additions) }
                addingApp = false
            },
        )
    }

    deleting?.let { rule ->
        YukiAlertDialog(
            onDismissRequest = { deleting = null },
            title = { Text(stringResource(R.string.susfs_remove)) },
            text = { Text(rule.optString("path")) },
            confirmButton = {
                TextButton(onClick = {
                    vm.change { SusfsInputs.replaceRule(it, rule.toString(), null) }
                    deleting = null
                }) { Text(stringResource(R.string.susfs_remove)) }
            },
            dismissButton = {
                TextButton(onClick = { deleting = null }) { Text(stringResource(R.string.susfs_cancel)) }
            },
        )
    }
}

@Composable
private fun ruleSummary(kind: String, rule: JSONObject): String = when (kind) {
    "path" -> stringResource(
        if (rule.optBoolean("looping")) R.string.susfs_loop else R.string.susfs_path_once,
    )
    "map" -> stringResource(R.string.susfs_map_hint)
    "kstat" -> if (rule.optString("type") == "static_kstat") stringResource(R.string.susfs_static_title)
    else stringResource(if (rule.optBoolean("full_clone")) R.string.susfs_clone else R.string.susfs_kstat_normal)
    else -> "→ ${rule.optString("destination")}\n${uidSchemeLabel(rule.optInt("uid_scheme"))}"
}

private fun uidSchemeLabel(scheme: Int): String = when (scheme) {
    0 -> "0 · Non-app UIDs"
    1 -> "1 · Root outside the KernelSU domain"
    2 -> "2 · Processes outside the KernelSU domain"
    else -> scheme.toString()
}

@Composable
private fun SusfsRuleEditor(
    kind: String,
    original: JSONObject?,
    status: SusfsStatus,
    writable: Boolean,
    onDismiss: () -> Unit,
    onSave: (JSONObject) -> Unit,
) {
    var path by remember { mutableStateOf(original?.optString("path") ?: "") }
    var destination by remember { mutableStateOf(original?.optString("destination") ?: "") }
    var looping by remember { mutableStateOf(original?.optBoolean("looping") ?: false) }
    var fullClone by remember { mutableStateOf(original?.optBoolean("full_clone") ?: false) }
    var uidScheme by remember { mutableStateOf(original?.optInt("uid_scheme") ?: 0) }

    val pathValid = SusfsInputs.validPath(path)
    val destinationValid = kind != "redirect" ||
        (SusfsInputs.validPath(destination) && destination != path)
    val valid = pathValid && destinationValid

    YukiAlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(if (original == null) R.string.susfs_add_rule else R.string.susfs_edit_rule)) },
        confirmButton = {
            TextButton(
                enabled = writable && valid,
                onClick = {
                    val replacement = JSONObject().put("type", kind).put("path", path.trim())
                    when (kind) {
                        "path" -> replacement.put("looping", looping)
                        "redirect" -> replacement
                            .put("destination", destination.trim())
                            .put("uid_scheme", uidScheme)
                        "kstat" -> replacement.put("full_clone", fullClone)
                    }
                    onSave(replacement)
                },
            ) { Text(stringResource(R.string.susfs_save)) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.susfs_cancel)) }
        },
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            YukiOutlinedTextField(
                value = path,
                onValueChange = { path = it },
                label = { Text(stringResource(R.string.susfs_path)) },
                singleLine = true,
                isError = path.isNotEmpty() && !pathValid,
            )
            if (kind == "redirect") {
                YukiOutlinedTextField(
                    value = destination,
                    onValueChange = { destination = it },
                    label = { Text(stringResource(R.string.susfs_destination)) },
                    singleLine = true,
                    isError = destination.isNotEmpty() && !destinationValid,
                )
                Text(stringResource(R.string.susfs_uid_selection), style = MaterialTheme.typography.titleSmall)
                listOf(0, 1, 2).forEach { scheme ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(
                            selected = uidScheme == scheme,
                            onClick = { uidScheme = scheme },
                            enabled = writable,
                        )
                        TextButton(onClick = { uidScheme = scheme }) { Text(uidSchemeLabel(scheme)) }
                    }
                }
            }
            if (kind == "path") {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = looping, onCheckedChange = { looping = it }, enabled = writable)
                    Text(stringResource(R.string.susfs_loop))
                }
                Text(stringResource(R.string.susfs_loop_hint), style = MaterialTheme.typography.bodySmall)
            }
            if (kind == "kstat") {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = fullClone, onCheckedChange = { fullClone = it }, enabled = writable)
                    Text(stringResource(R.string.susfs_clone))
                }
                Text(stringResource(R.string.susfs_clone_hint), style = MaterialTheme.typography.bodySmall)
            }
            if (path.isNotEmpty() && !pathValid) {
                Text(stringResource(R.string.susfs_path_invalid), color = MaterialTheme.colorScheme.error)
            }
        }
    }
}

@Composable
private fun SusfsBatchDialog(
    kind: String,
    schemes: Set<Int>,
    writable: Boolean,
    onDismiss: () -> Unit,
    onSave: (List<JSONObject>) -> Unit,
) {
    var text by remember { mutableStateOf("") }
    var uidScheme by remember { mutableStateOf(0) }
    var looping by remember { mutableStateOf(false) }

    val parsed = remember(kind, text, uidScheme, looping) {
        runCatching { SusfsInputs.batchRules(kind, text, uidScheme, looping, schemes) }
    }

    YukiAlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.susfs_batch_add)) },
        confirmButton = {
            TextButton(
                enabled = writable && parsed.isSuccess,
                onClick = { onSave(parsed.getOrThrow()) },
            ) { Text(stringResource(R.string.susfs_save)) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.susfs_cancel)) }
        },
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(
                stringResource(
                    if (kind == "redirect") R.string.susfs_batch_redirect_hint else R.string.susfs_batch_hint,
                ),
                style = MaterialTheme.typography.bodySmall,
            )
            YukiOutlinedTextField(
                value = text,
                onValueChange = { text = it },
                label = { Text(stringResource(R.string.susfs_batch_input)) },
                minLines = 5,
            )
            if (kind == "redirect") {
                Text(stringResource(R.string.susfs_uid_selection), style = MaterialTheme.typography.titleSmall)
                schemes.forEach { scheme ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(
                            selected = uidScheme == scheme,
                            onClick = { uidScheme = scheme },
                        )
                        TextButton(onClick = { uidScheme = scheme }) { Text(uidSchemeLabel(scheme)) }
                    }
                }
            }
            if (kind == "path") {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = looping, onCheckedChange = { looping = it })
                    Text(stringResource(R.string.susfs_loop))
                }
            }
            parsed.fold(
                onSuccess = { Text(stringResource(R.string.susfs_batch_count, it.size)) },
                onFailure = {
                    Text(
                        if (text.isBlank()) stringResource(R.string.susfs_batch_empty)
                        else stringResource(R.string.susfs_batch_invalid, it.message.orEmpty()),
                        color = MaterialTheme.colorScheme.error,
                    )
                },
            )
        }
    }
}

@Composable
private fun SusfsAppPathPicker(
    config: JSONObject?,
    writable: Boolean,
    vm: SusfsViewModel,
    onDismiss: () -> Unit,
    onSave: (List<JSONObject>) -> Unit,
) {
    LaunchedEffect(Unit) { vm.loadPickerApps() }
    var selected by remember { mutableStateOf(emptySet<String>()) }
    var query by remember { mutableStateOf("") }
    val apps = vm.state.collectAsStateWithLifecycle().value.pickerApps
    val existing = remember(config?.toString()) { SusfsInputs.appPathPackages(config ?: JSONObject()) }

    val filtered = apps.asSequence()
        .filter { it.packageName !in existing }
        .filter { query.isBlank() || it.label.contains(query, true) || it.packageName.contains(query, true) }
        .sortedBy { it.label.lowercase() }
        .toList()

    YukiModalBottomSheet(onDismissRequest = onDismiss) {
        Column(Modifier.fillMaxWidth().padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(stringResource(R.string.susfs_app_path_add), style = MaterialTheme.typography.titleLarge)
                    Text(
                        stringResource(R.string.susfs_app_path_selected, selected.size),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
                TextButton(onClick = onDismiss) { Text(stringResource(R.string.susfs_cancel)) }
            }
            Text(
                stringResource(R.string.susfs_app_path_scope),
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(vertical = 8.dp),
            )
            YukiOutlinedTextField(
                value = query,
                onValueChange = { query = it },
                label = { Text(stringResource(R.string.susfs_priority_search)) },
                singleLine = true,
                modifier = Modifier.padding(vertical = 8.dp),
            )
            LazyColumn(modifier = Modifier.weight(1f)) {
                items(filtered, key = { it.packageName }) { app ->
                    val checked = selected.contains(app.packageName)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Checkbox(
                            checked = checked,
                            enabled = writable,
                            onCheckedChange = {
                                selected = if (checked) selected - app.packageName else selected + app.packageName
                            },
                        )
                        Column(Modifier.weight(1f)) {
                            Text(app.label, maxLines = 1)
                            Text(
                                app.packageName,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
            Row(horizontalArrangement = Arrangement.End, modifier = Modifier.fillMaxWidth()) {
                TextButton(onClick = onDismiss) { Text(stringResource(R.string.susfs_cancel)) }
                TextButton(
                    enabled = writable && selected.isNotEmpty(),
                    onClick = { onSave(selected.flatMap { SusfsInputs.appPathRules(it) }) },
                ) { Text(stringResource(R.string.susfs_save)) }
            }
        }
    }
}
