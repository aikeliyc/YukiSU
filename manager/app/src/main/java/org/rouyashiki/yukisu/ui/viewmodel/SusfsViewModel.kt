package org.rouyashiki.yukisu.ui.viewmodel

import android.content.pm.ApplicationInfo
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import org.rouyashiki.yukisu.ksuApp
import org.rouyashiki.yukisu.data.susfs.SusfsApplyReport
import org.rouyashiki.yukisu.data.susfs.SusfsDataSource
import org.rouyashiki.yukisu.data.susfs.SusfsRepository
import org.rouyashiki.yukisu.data.susfs.SusfsStatus

data class SusfsAppEntry(
    val label: String,
    val packageName: String,
    val uid: Int,
    val system: Boolean,
)

data class SusfsUiState(
    val status: SusfsStatus = SusfsStatus(),
    val config: String? = null,
    val busy: Boolean = false,
    val message: String? = null,
    val report: SusfsApplyReport? = null,
    val savedNotice: Boolean = false,
    val pickerApps: List<SusfsAppEntry> = emptyList(),
    val pickerLoading: Boolean = false,
)

class SusfsViewModel(
    private val repository: SusfsDataSource = SusfsRepository(),
) : ViewModel() {

    private val mutable = MutableStateFlow(SusfsUiState())
    val state = mutable.asStateFlow()

    private var token = 0

    fun refresh() {
        if (mutable.value.busy) return
        val request = ++token
        viewModelScope.launch {
            try {
                val status = repository.status()
                val config = if (status.error == null) repository.export() else null
                if (request == token) {
                    mutable.update {
                        it.copy(status = status, config = config, savedNotice = false)
                    }
                }
            } catch (e: Exception) {
                if (request == token) {
                    mutable.update {
                        it.copy(
                            status = SusfsStatus(protocol = "root_unavailable", error = e.message),
                            config = null,
                        )
                    }
                }
            }
        }
    }

    private fun operation(
        applying: Boolean = false,
        saved: Boolean = true,
        block: suspend () -> String,
    ) {
        if (mutable.value.busy) return
        val request = ++token
        mutable.update {
            it.copy(busy = true, message = null, savedNotice = false,
                report = if (applying) null else it.report)
        }
        viewModelScope.launch {
            try {
                val result = block()
                val report = if (applying) SusfsApplyReport.parse(result) else null
                if (request == token) {
                    mutable.update {
                        it.copy(message = null, report = report ?: it.report,
                            savedNotice = !applying && saved)
                    }
                }
            } catch (e: Exception) {
                if (request == token) {
                    mutable.update {
                        it.copy(message = e.message ?: "Operation timed out; refresh status before retrying")
                    }
                }
            } finally {
                if (request == token) {
                    mutable.update { it.copy(busy = false) }
                    refresh()
                }
            }
        }
    }

    fun save(text: String) {
        if (!mutable.value.status.canImport) return
        operation(saved = true) { repository.save(text); text }
    }

    fun apply() {
        if (!mutable.value.status.writable) return
        operation(applying = true) { repository.apply() }
    }

    fun change(edit: (JSONObject) -> Unit) {
        if (!mutable.value.status.writable) return
        operation(saved = true) {
            val json = JSONObject(repository.export())
            edit(json)
            val text = json.toString()
            repository.save(text)
            text
        }
    }

    fun switchOwnership(target: String) =
        operation(saved = false) { repository.switchOwnership(target); target }

    fun confirmOwnership() = operation(saved = false) { repository.confirmOwnership(); "ok" }

    fun cancelOwnership() = operation(saved = false) { repository.cancelOwnership(); "ok" }

    fun restoreSchema1() = operation(saved = true) { repository.restoreSchema1(); "ok" }

    fun clearMessage() = mutable.update { it.copy(message = null) }

    fun reportMessage(message: String?) = mutable.update { it.copy(message = message) }

    fun loadPickerApps() {
        if (mutable.value.pickerApps.isNotEmpty() || mutable.value.pickerLoading) return
        mutable.update { it.copy(pickerLoading = true) }
        viewModelScope.launch {
            val entries = withContext(Dispatchers.IO) {
                val pm = ksuApp.packageManager
                pm.getInstalledApplications(0).map { info ->
                    val label = pm.getApplicationLabel(info).toString()
                    SusfsAppEntry(
                        label = label,
                        packageName = info.packageName,
                        uid = info.uid,
                        system = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0,
                    )
                }.sortedBy { it.label.lowercase() }
            }
            mutable.update { it.copy(pickerApps = entries, pickerLoading = false) }
        }
    }
}
