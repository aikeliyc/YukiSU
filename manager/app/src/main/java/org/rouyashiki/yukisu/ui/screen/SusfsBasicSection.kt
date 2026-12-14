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
import org.rouyashiki.yukisu.data.susfs.SusfsCapabilityState
import org.rouyashiki.yukisu.data.susfs.SusfsStatus
import org.rouyashiki.yukisu.ui.component.YukiAlertDialog
import org.rouyashiki.yukisu.ui.component.YukiOutlinedTextField
import org.rouyashiki.yukisu.ui.component.YukiModalBottomSheet
import org.rouyashiki.yukisu.ui.viewmodel.SusfsViewModel

@Composable
internal fun SusfsBasicSection(
    config: JSONObject?,
    status: SusfsStatus,
    writable: Boolean,
    vm: SusfsViewModel,
) {
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        SectionTitle(stringResource(R.string.susfs_settings))

        SusfsThreeStateItem(
            labelRes = R.string.susfs_hide_mounts,
            key = "hide_mounts",
            supported = status.capabilities.hideMounts,
            status = status,
            config = config,
            writable = writable,
            vm = vm,
        )
        SusfsThreeStateItem(
            labelRes = R.string.susfs_logging,
            key = "logging",
            supported = status.capabilities.logging,
            status = status,
            config = config,
            writable = writable,
            vm = vm,
        )
        SusfsThreeStateItem(
            labelRes = R.string.susfs_avc,
            key = "avc_spoof",
            supported = status.capabilities.avcSpoof || status.capabilities.avcSpoofUnconfirmed,
            status = status,
            config = config,
            writable = writable,
            vm = vm,
        )

        SusfsUnameItem(config, status, writable, vm)
        SusfsCmdlineItem(config, status, writable, vm)
        SusfsPriorityUidItem(config, status, writable, vm)
    }
}

@Composable
private fun SusfsThreeStateItem(
    labelRes: Int,
    key: String,
    supported: Boolean,
    status: SusfsStatus,
    config: JSONObject?,
    writable: Boolean,
    vm: SusfsViewModel,
) {
    var editing by remember { mutableStateOf(false) }
    val settings = config?.optJSONObject("settings")
    val mode = when {
        settings == null || settings.isNull(key) -> 0
        settings.optBoolean(key) -> 1
        else -> 2
    }
    val reason = susfsDisabledReason(status, supported, writable)
    val avcUnconfirmed = key == "avc_spoof" && status.capabilities.avcSpoofUnconfirmed
    ListItem(
        enabled = writable && (supported || mode != 0),
        onClick = { editing = true },
        headlineContent = { Text(stringResource(labelRes)) },
        supportingContent = {
            Text(
                reason ?: stringResource(
                    if (avcUnconfirmed) R.string.susfs_state_unknown
                    else R.string.susfs_three_state_hint,
                ),
            )
        },
        trailingContent = {
            Text(
                stringResource(
                    listOf(R.string.susfs_unmanaged, R.string.susfs_on, R.string.susfs_off)[mode],
                ),
                color = MaterialTheme.colorScheme.primary,
            )
        },
    )

    if (editing) {
        SusfsChoiceDialog(
            title = stringResource(labelRes),
            current = mode,
            writable = writable && (supported || mode != 0),
            onDismiss = { editing = false },
        ) { index ->
            vm.change {
                val s = it.getJSONObject("settings")
                s.put(key, when (index) { 1 -> true; 2 -> false; else -> JSONObject.NULL })
            }
            editing = false
        }
    }
}

@Composable
private fun SusfsChoiceDialog(
    title: String,
    current: Int,
    writable: Boolean,
    onDismiss: () -> Unit,
    onSelect: (Int) -> Unit,
) {
    val options = listOf(R.string.susfs_unmanaged, R.string.susfs_on, R.string.susfs_off)
    YukiAlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        confirmButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.susfs_cancel)) } },
    ) {
        Column {
            options.forEachIndexed { index, labelRes ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    RadioButton(
                        selected = current == index,
                        onClick = { if (writable) onSelect(index) },
                        enabled = writable,
                    )
                    TextButton(onClick = { if (writable) onSelect(index) }) {
                        Text(stringResource(labelRes))
                    }
                }
            }
        }
    }
}

@Composable
private fun SusfsUnameItem(
    config: JSONObject?,
    status: SusfsStatus,
    writable: Boolean,
    vm: SusfsViewModel,
) {
    var editing by remember { mutableStateOf(false) }
    val uname = config?.optJSONObject("settings")?.optJSONObject("uname")
    val supported = status.capabilities.uname
    val reason = susfsDisabledReason(status, supported, writable)

    ListItem(
        enabled = writable && supported,
        onClick = { editing = true },
        leadingContent = { Icon(Icons.Rounded.Tune, null) },
        headlineContent = { Text(stringResource(R.string.susfs_uname)) },
        supportingContent = {
            Text(
                reason ?: if (uname == null) stringResource(R.string.susfs_unmanaged)
                else "${stringResource(R.string.susfs_release)}: ${uname.optString("release")}\n" +
                    "${stringResource(R.string.susfs_version)}: ${uname.optString("version")}",
            )
        },
    )
    ListItem(
        enabled = writable && supported,
        onClick = {
            vm.change {
                it.getJSONObject("settings").put(
                    "uname",
                    JSONObject().put("release", "default").put("version", "default"),
                )
            }
        },
        headlineContent = { Text(stringResource(R.string.susfs_restore_uname)) },
        supportingContent = { Text(stringResource(R.string.susfs_restore_hint)) },
    )

    if (editing) {
        var release by remember { mutableStateOf(uname?.optString("release") ?: "default") }
        var version by remember { mutableStateOf(uname?.optString("version") ?: "default") }
        val valid = release.isNotBlank() && version.isNotBlank() &&
            release.length < 65 && version.length < 65
        YukiAlertDialog(
            onDismissRequest = { editing = false },
            title = { Text(stringResource(R.string.susfs_uname)) },
            confirmButton = {
                TextButton(
                    enabled = writable && valid,
                    onClick = {
                        vm.change {
                            it.getJSONObject("settings").put(
                                "uname",
                                JSONObject().put("release", release).put("version", version),
                            )
                        }
                        editing = false
                    },
                ) { Text(stringResource(R.string.susfs_save)) }
            },
            dismissButton = {
                TextButton(onClick = { editing = false }) { Text(stringResource(R.string.susfs_cancel)) }
            },
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(stringResource(R.string.susfs_uname_hint), style = MaterialTheme.typography.bodySmall)
                YukiOutlinedTextField(
                    value = release,
                    onValueChange = { release = it },
                    label = { Text(stringResource(R.string.susfs_release)) },
                    singleLine = true,
                    isError = !valid,
                )
                YukiOutlinedTextField(
                    value = version,
                    onValueChange = { version = it },
                    label = { Text(stringResource(R.string.susfs_version)) },
                    singleLine = true,
                    isError = !valid,
                )
                if (!valid) Text(
                    stringResource(R.string.susfs_uname_invalid),
                    color = MaterialTheme.colorScheme.error,
                )
            }
        }
    }
}

@Composable
private fun SusfsCmdlineItem(
    config: JSONObject?,
    status: SusfsStatus,
    writable: Boolean,
    vm: SusfsViewModel,
) {
    var editing by remember { mutableStateOf(false) }
    val settings = config?.optJSONObject("settings")
    val value = if (settings == null || settings.isNull("cmdline")) "" else settings.optString("cmdline")
    val managed = settings != null && !settings.isNull("cmdline")
    val supported = status.capabilities.cmdline
    val reason = susfsDisabledReason(status, supported, writable)

    ListItem(
        enabled = writable && supported,
        onClick = { editing = true },
        headlineContent = { Text(stringResource(R.string.susfs_cmdline)) },
        supportingContent = {
            Text(
                reason ?: when {
                    !managed -> stringResource(R.string.susfs_unmanaged)
                    value.isEmpty() -> stringResource(R.string.susfs_restore_cmdline)
                    else -> value
                },
            )
        },
    )
    ListItem(
        enabled = writable && supported,
        onClick = {
            vm.change { it.getJSONObject("settings").put("cmdline", "") }
        },
        headlineContent = { Text(stringResource(R.string.susfs_restore_cmdline)) },
        supportingContent = { Text(stringResource(R.string.susfs_restore_cmdline_hint)) },
    )

    if (editing) {
        var text by remember { mutableStateOf(value) }
        val valid = text.isBlank() || text.toByteArray(Charsets.UTF_8).size < 8192
        YukiAlertDialog(
            onDismissRequest = { editing = false },
            title = { Text(stringResource(R.string.susfs_cmdline)) },
            confirmButton = {
                TextButton(
                    enabled = writable && valid,
                    onClick = {
                        vm.change { it.getJSONObject("settings").put("cmdline", text) }
                        editing = false
                    },
                ) { Text(stringResource(R.string.susfs_save)) }
            },
            dismissButton = {
                TextButton(onClick = { editing = false }) { Text(stringResource(R.string.susfs_cancel)) }
            },
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(stringResource(R.string.susfs_cmdline_hint), style = MaterialTheme.typography.bodySmall)
                YukiOutlinedTextField(
                    value = text,
                    onValueChange = { text = it },
                    label = { Text(stringResource(R.string.susfs_cmdline)) },
                    minLines = 3,
                    isError = !valid,
                )
                if (!valid) Text(
                    stringResource(R.string.susfs_text_invalid),
                    color = MaterialTheme.colorScheme.error,
                )
            }
        }
    }
}

@Composable
private fun SusfsPriorityUidItem(
    config: JSONObject?,
    status: SusfsStatus,
    writable: Boolean,
    vm: SusfsViewModel,
) {
    var editing by remember { mutableStateOf(false) }
    val settings = config?.optJSONObject("settings")
    val saved = settings?.optJSONArray("priority_uid_filter")
    val names = remember(saved?.toString()) {
        saved?.let { arr -> (0 until arr.length()).map { arr.getString(it) }.toSet() }
    }
    if (!status.showPriorityUidFilter(names != null)) return
    val supported = status.priorityUidState == SusfsCapabilityState.Available

    ListItem(
        onClick = { editing = true },
        enabled = config != null,
        headlineContent = { Text(stringResource(R.string.susfs_priority_apps)) },
        supportingContent = {
            Text(
                if (status.priorityUidState.name == "Unknown") stringResource(R.string.susfs_state_unknown)
                else susfsDisabledReason(status, supported, writable)
                    ?: if (names == null) stringResource(R.string.susfs_unmanaged)
                    else stringResource(R.string.susfs_priority_count, names.size),
            )
        },
    )
    ListItem(
        onClick = {
            vm.change { it.getJSONObject("settings").put("priority_uid_filter", JSONObject.NULL) }
        },
        enabled = writable && supported,
        headlineContent = { Text(stringResource(R.string.susfs_priority_stop)) },
        supportingContent = { Text(stringResource(R.string.susfs_priority_stop_hint)) },
    )
    ListItem(
        headlineContent = { Text(stringResource(R.string.susfs_priority_hint)) },
        supportingContent = { Text(stringResource(R.string.susfs_priority_unverified)) },
    )

    if (editing) {
        SusfsPriorityPicker(
            initial = names.orEmpty(),
            editable = writable && supported,
            vm = vm,
            onDismiss = { editing = false },
        )
    }
}

@Composable
private fun SusfsPriorityPicker(
    initial: Set<String>,
    editable: Boolean,
    vm: SusfsViewModel,
    onDismiss: () -> Unit,
) {
    LaunchedEffect(Unit) { vm.loadPickerApps() }
    var selected by remember { mutableStateOf(initial) }
    var query by remember { mutableStateOf("") }
    var showSystem by remember { mutableStateOf(false) }
    val apps = vm.state.collectAsStateWithLifecycle().value.pickerApps

    val filtered = apps.asSequence()
        .filter { showSystem || !it.system }
        .filter { query.isBlank() || it.label.contains(query, true) || it.packageName.contains(query, true) }
        .sortedBy { it.label.lowercase() }
        .toList()

    YukiModalBottomSheet(onDismissRequest = onDismiss) {
        Column(Modifier.fillMaxWidth().padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(stringResource(R.string.susfs_priority_apps), style = MaterialTheme.typography.titleLarge)
                    Text(
                        stringResource(R.string.susfs_priority_count, selected.size),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
                TextButton(onClick = onDismiss) { Text(stringResource(R.string.susfs_cancel)) }
            }
            YukiOutlinedTextField(
                value = query,
                onValueChange = { query = it },
                label = { Text(stringResource(R.string.susfs_priority_search)) },
                singleLine = true,
                modifier = Modifier.padding(vertical = 8.dp),
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = showSystem, onCheckedChange = { showSystem = it })
                Text(stringResource(R.string.show_system_apps))
            }
            Text(
                stringResource(R.string.susfs_priority_shared),
                style = MaterialTheme.typography.bodySmall,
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
                            enabled = editable,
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
                    enabled = editable,
                    onClick = {
                        vm.change {
                            it.getJSONObject("settings").put(
                                "priority_uid_filter",
                                JSONArray(selected.sorted()),
                            )
                        }
                        onDismiss()
                    },
                ) { Text(stringResource(R.string.susfs_save)) }
            }
        }
    }
}
