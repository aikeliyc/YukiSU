package org.rouyashiki.yukisu.ui.screen

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.ramcosta.composedestinations.annotation.Destination
import com.ramcosta.composedestinations.annotation.RootGraph
import com.ramcosta.composedestinations.navigation.DestinationsNavigator
import org.json.JSONObject
import org.rouyashiki.yukisu.R
import org.rouyashiki.yukisu.data.susfs.SusfsStatus
import org.rouyashiki.yukisu.ui.component.SwitchItem
import org.rouyashiki.yukisu.ui.component.YukiLargeTopAppBar
import org.rouyashiki.yukisu.ui.component.rememberYukiTopAppBarScrollBehavior
import org.rouyashiki.yukisu.ui.viewmodel.SusfsViewModel

private enum class SusfsTab(val labelRes: Int) {
    Overview(R.string.susfs_overview),
    Basic(R.string.susfs_settings),
    Paths(R.string.susfs_tab_paths),
    Disguise(R.string.susfs_tab_spoof),
    Redirect(R.string.susfs_tab_redirect),
}

@Destination<RootGraph>
@Composable
fun SusfsScreen(navigator: DestinationsNavigator) {
    val vm = viewModel<SusfsViewModel>()
    val state by vm.state.collectAsStateWithLifecycle()
    val context = androidx.compose.ui.platform.LocalContext.current
    val scrollBehavior = rememberYukiTopAppBarScrollBehavior()
    val selectedTab = remember { mutableStateOf(SusfsTab.Overview) }

    LaunchedEffect(Unit) { vm.refresh() }

    val config = remember(state.config) { state.config?.let(::JSONObject) }
    val writable = state.status.writable && !state.busy && config != null

    val importLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        uri ?: return@rememberLauncherForActivityResult
        vm.loadPickerApps()
        runCatching {
            context.contentResolver.openInputStream(uri)?.use { input ->
                val text = input.readBytes().toString(Charsets.UTF_8)
                require(text.length <= 128 * 1024) { "Configuration exceeds 128 KiB" }
                vm.save(text)
            }
        }.onFailure { vm.reportMessage(it.message ?: "Import failed") }
    }

    val exportLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        uri ?: return@rememberLauncherForActivityResult
        runCatching {
            context.contentResolver.openOutputStream(uri)?.use { out ->
                out.write((state.config ?: "").toByteArray(Charsets.UTF_8))
            }
        }.onFailure { vm.reportMessage(it.message ?: "Export failed") }
    }

    Scaffold(
        modifier = Modifier.nestedScroll(scrollBehavior.nestedScrollConnection),
        topBar = {
            YukiLargeTopAppBar(
                title = { Text(stringResource(R.string.susfs_title)) },
                navigationIcon = {
                    IconButton(onClick = { navigator.popBackStack() }) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = stringResource(R.string.back))
                    }
                },
                actions = {
                    TextButton(onClick = vm::refresh, enabled = !state.busy) {
                        Text(stringResource(R.string.susfs_refresh))
                    }
                },
                scrollBehavior = scrollBehavior,
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState()),
        ) {
            SusfsTabRow(selectedTab.value) { selectedTab.value = it }

            SusfsNotice(state.status, state.message, state.savedNotice, writable, vm::apply)

            when (selectedTab.value) {
                SusfsTab.Overview -> SusfsOverview(
                    state = state,
                    config = config,
                    writable = writable,
                    vm = vm,
                    onImport = { importLauncher.launch(arrayOf("application/json", "text/plain")) },
                    onExport = { exportLauncher.launch("yukisu-susfs.json") },
                )
                SusfsTab.Basic -> SusfsBasicSection(config, state.status, writable, vm)
                SusfsTab.Paths -> SusfsRuleSection("path", config, state.status, writable, vm)
                SusfsTab.Disguise -> {
                    SusfsRuleSection("map", config, state.status, writable, vm)
                    SusfsRuleSection("kstat", config, state.status, writable, vm)
                }
                SusfsTab.Redirect -> SusfsRuleSection("redirect", config, state.status, writable, vm)
            }
        }
    }
}

@Composable
private fun SusfsTabRow(selected: SusfsTab, onSelect: (SusfsTab) -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 8.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        SusfsTab.entries.forEach { tab ->
            FilterChip(
                selected = tab == selected,
                onClick = { onSelect(tab) },
                label = { Text(stringResource(tab.labelRes)) },
            )
        }
    }
}

@Composable
internal fun susfsDisabledReason(status: SusfsStatus, supported: Boolean, writable: Boolean? = null): String? = when {
    status.protocol == "root_unavailable" -> stringResource(R.string.susfs_root)
    status.protocol == "unknown_protocol" -> stringResource(R.string.susfs_readonly)
    status.protocol == "not_detected" -> stringResource(R.string.susfs_absent)
    status.protocol != "compatible" -> stringResource(R.string.susfs_probe)
    status.error != null -> stringResource(R.string.susfs_config_invalid)
    status.ownership == "external" -> stringResource(R.string.susfs_owner_external_reason)
    status.ownership == "unknown" -> stringResource(R.string.susfs_owner_unknown_reason)
    status.pendingOwner != null -> stringResource(R.string.susfs_owner_pending_reason)
    writable == false -> stringResource(R.string.susfs_busy_reason)
    !supported -> stringResource(R.string.susfs_unsupported)
    else -> null
}

@Composable
private fun SusfsNotice(
    status: SusfsStatus,
    message: String?,
    savedNotice: Boolean,
    writable: Boolean,
    onApply: () -> Unit,
) {
    val reason = susfsDisabledReason(status, true)
    if (reason == null && message == null && !savedNotice) return
    Column(Modifier.padding(horizontal = 16.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        reason?.let {
            NoticeRow(
                title = it,
                supporting = status.error,
                icon = Icons.Rounded.Info,
            )
        }
        message?.let {
            NoticeRow(
                title = it,
                icon = Icons.Rounded.ErrorOutline,
                tint = MaterialTheme.colorScheme.error,
            )
        }
        if (savedNotice) {
            NoticeRow(
                title = stringResource(R.string.susfs_save_success),
                supporting = stringResource(R.string.susfs_save_success_hint),
                icon = Icons.Rounded.CheckCircle,
            )
            if (writable) {
                Button(onClick = onApply, modifier = Modifier.fillMaxWidth()) {
                    Icon(Icons.Rounded.PlayArrow, null)
                    Spacer(Modifier.width(8.dp))
                    Text(stringResource(R.string.susfs_apply_saved))
                }
            }
        }
    }
}

@Composable
private fun NoticeRow(
    title: String,
    supporting: String? = null,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    tint: androidx.compose.ui.graphics.Color = MaterialTheme.colorScheme.onSurfaceVariant,
) {
    ListItem(
        leadingContent = { Icon(icon, null, tint = tint) },
        headlineContent = { Text(title, color = tint) },
        supportingContent = supporting?.let { { Text(it) } },
        colors = ListItemDefaults.colors(
            containerColor = MaterialTheme.colorScheme.surfaceContainer.copy(alpha = 0.5f),
        ),
    )
}

@Composable
internal fun SectionTitle(text: String) {
    Text(
        text = text,
        style = MaterialTheme.typography.labelLarge,
        fontWeight = FontWeight.Normal,
        color = MaterialTheme.colorScheme.primary,
        modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
    )
}

private fun protocolLabel(status: SusfsStatus): Int = when (status.protocol) {
    "compatible" -> R.string.susfs_compatible
    "not_detected" -> R.string.susfs_absent
    "unknown_protocol" -> R.string.susfs_readonly
    "root_unavailable" -> R.string.susfs_root
    else -> R.string.susfs_probe
}

private fun providerLabelRes(status: SusfsStatus): Int = when (status.implementation) {
    "lkm" -> R.string.susfs_provider_lkm
    "builtin" -> R.string.susfs_provider_builtin
    else -> if (status.protocol == "not_detected") R.string.susfs_provider_not_detected else R.string.susfs_provider_unknown
}

private fun ownershipLabel(status: SusfsStatus): Int = when (status.ownership) {
    "builtin" -> R.string.susfs_owner_builtin
    "external" -> R.string.susfs_owner_external
    "pending" -> R.string.susfs_owner_pending
    else -> R.string.susfs_owner_unknown
}

@Composable
private fun SusfsOverview(
    state: org.rouyashiki.yukisu.ui.viewmodel.SusfsUiState,
    config: JSONObject?,
    writable: Boolean,
    vm: SusfsViewModel,
    onImport: () -> Unit,
    onExport: () -> Unit,
) {
    val status = state.status
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        SectionTitle(stringResource(R.string.susfs_overview))
        ListItem(
            leadingContent = { Icon(Icons.Rounded.VisibilityOff, null) },
            headlineContent = { Text(stringResource(protocolLabel(status))) },
            supportingContent = {
                Text(
                    listOf(
                        stringResource(R.string.susfs_provider_label, stringResource(providerLabelRes(status))),
                        listOf(status.version, status.variant).filter(String::isNotEmpty).joinToString(" · "),
                        if (status.protocol == "compatible" && !status.audited) stringResource(R.string.susfs_unaudited),
                    ).filter(String::isNotEmpty).joinToString("\n"),
                )
            },
        )

        ListItem(
            leadingContent = { Icon(Icons.Rounded.ManageAccounts, null) },
            headlineContent = { Text(stringResource(ownershipLabel(status))) },
            supportingContent = { Text(stringResource(R.string.susfs_ownership)) },
        )

        if (status.pendingOwner != null) {
            ListItem(
                enabled = status.switchReady && !state.busy,
                onClick = vm::confirmOwnership,
                headlineContent = { Text(stringResource(R.string.susfs_owner_confirm)) },
                supportingContent = {
                    Text(
                        stringResource(
                            if (status.switchReady) R.string.susfs_owner_ready else R.string.susfs_owner_reboot,
                        ),
                    )
                },
            )
        } else if (status.ownership in setOf("builtin", "external")) {
            ListItem(
                enabled = !state.busy,
                onClick = {
                    vm.switchOwnership(if (status.ownership == "builtin") "external" else "builtin")
                },
                headlineContent = {
                    Text(
                        stringResource(
                            if (status.ownership == "builtin") R.string.susfs_owner_to_external
                            else R.string.susfs_owner_to_builtin,
                        ),
                    )
                },
                supportingContent = { Text(stringResource(R.string.susfs_owner_switch_hint)) },
            )
        }

        ListItem(
            headlineContent = {
                Text(
                    when {
                        config == null -> stringResource(R.string.susfs_config_unavailable)
                        !status.configured -> stringResource(R.string.susfs_config_none)
                        else -> stringResource(R.string.susfs_saved_counts, config.optJSONArray("rules")?.length() ?: 0)
                    },
                )
            },
        )

        SwitchItem(
            icon = Icons.Rounded.Bootstrap,
            title = stringResource(R.string.susfs_automatic),
            summary = stringResource(R.string.susfs_automatic_hint),
            checked = status.automatic,
            enabled = writable,
            onCheckedChange = { value -> vm.change { it.put("automatic", value) } },
        )

        Button(
            onClick = vm::apply,
            enabled = writable,
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp),
        ) {
            Icon(Icons.Rounded.PlayArrow, null)
            Spacer(Modifier.width(8.dp))
            Text(stringResource(R.string.susfs_apply))
        }

        SectionTitle(stringResource(R.string.susfs_config))
        ListItem(
            enabled = status.canImport && !state.busy,
            onClick = onImport,
            leadingContent = { Icon(Icons.Rounded.FileOpen, null) },
            headlineContent = { Text(stringResource(R.string.susfs_import)) },
        )
        ListItem(
            enabled = config != null && !state.busy,
            onClick = onExport,
            leadingContent = { Icon(Icons.Rounded.SaveAlt, null) },
            headlineContent = { Text(stringResource(R.string.susfs_export)) },
        )
        if (status.schema1BackupAvailable) {
            ListItem(
                enabled = status.canImport && !state.busy,
                onClick = vm::restoreSchema1,
                leadingContent = { Icon(Icons.Rounded.Restore, null) },
                headlineContent = { Text(stringResource(R.string.susfs_restore_schema1)) },
                supportingContent = { Text(stringResource(R.string.susfs_restore_schema1_hint)) },
            )
        }

        SusfsCapabilitySection(status)
        SusfsReportSection(state.report ?: status.receipt)
    }
}

@Composable
private fun SusfsCapabilitySection(status: SusfsStatus) {
    SectionTitle(stringResource(R.string.susfs_capabilities))
    val caps = status.capabilities
    val items = listOf(
        R.string.susfs_hide_mounts to caps.hideMounts,
        R.string.susfs_logging to caps.logging,
        R.string.susfs_avc to caps.avcSpoof,
        R.string.susfs_uname to caps.uname,
        R.string.susfs_cmdline to caps.cmdline,
        R.string.susfs_path_rules to caps.path,
        R.string.susfs_map_rules to caps.map,
        R.string.susfs_kstat_rules to caps.dynamicKstat,
        R.string.susfs_clone to caps.fullClone,
        R.string.susfs_static_title to caps.staticKstat,
        R.string.susfs_redirect_rules to caps.redirect,
        R.string.susfs_modules to caps.hiddenModules,
        R.string.susfs_prefixes to caps.mountPrefixes,
    )
    items.forEach { (titleRes, supported) ->
        ListItem(
            leadingContent = {
                Icon(
                    if (supported) Icons.Rounded.CheckCircle else Icons.Rounded.Block,
                    null,
                )
            },
            headlineContent = { Text(stringResource(titleRes)) },
            supportingContent = {
                Text(
                    stringResource(
                        when {
                            supported -> R.string.susfs_available
                            else -> R.string.susfs_unavailable
                        },
                    ),
                )
            },
        )
    }
}

@Composable
private fun SusfsReportSection(report: org.rouyashiki.yukisu.data.susfs.SusfsApplyReport?) {
    report ?: return
    SectionTitle(stringResource(R.string.susfs_last_report))
    ListItem(
        headlineContent = { Text(report.status) },
        supportingContent = {
            Text(
                stringResource(
                    R.string.susfs_report_counts,
                    report.applied.size,
                    report.failures.size,
                    report.skipped.size,
                    report.deferred.size,
                    report.pendingReboot.size,
                ),
            )
        },
    )
    report.failures.forEach { (key, error) ->
        ListItem(
            leadingContent = { Icon(Icons.Rounded.ErrorOutline, null, tint = MaterialTheme.colorScheme.error) },
            headlineContent = { Text(susfsOperationName(key)) },
            supportingContent = { Text(error, color = MaterialTheme.colorScheme.error) },
        )
    }
    report.skipped.forEach { (key, reason) ->
        ListItem(
            leadingContent = { Icon(Icons.Rounded.Block, null) },
            headlineContent = { Text(susfsOperationName(key)) },
            supportingContent = { Text(reason.ifBlank { stringResource(R.string.susfs_skipped) }) },
        )
    }
    report.deferred.forEach { key ->
        ListItem(
            leadingContent = { Icon(Icons.Rounded.Schedule, null) },
            headlineContent = { Text(susfsOperationName(key)) },
            supportingContent = { Text(stringResource(R.string.susfs_deferred)) },
        )
    }
    report.pendingReboot.forEach { key ->
        ListItem(
            leadingContent = { Icon(Icons.Rounded.Schedule, null) },
            headlineContent = { Text(susfsOperationName(key)) },
            supportingContent = { Text(stringResource(R.string.susfs_pending)) },
        )
    }
}

@Composable
internal fun susfsOperationName(key: String): String {
    val prefix = key.substringBefore(':')
    val name = stringResource(
        when (prefix) {
            "path" -> R.string.susfs_path_rules
            "map" -> R.string.susfs_map_rules
            "kstat" -> R.string.susfs_kstat_rules
            "static_kstat" -> R.string.susfs_static_title
            "redirect" -> R.string.susfs_redirect_rules
            "module" -> R.string.susfs_modules
            "prefix" -> R.string.susfs_prefixes
            "uname" -> R.string.susfs_uname
            "cmdline" -> R.string.susfs_cmdline
            "hide_mounts" -> R.string.susfs_hide_mounts
            "logging" -> R.string.susfs_logging
            "avc_spoof" -> R.string.susfs_avc
            else -> R.string.susfs_rules
        },
    )
    return if (':' in key) "$name · ${key.substringAfter(':')}" else name
}
