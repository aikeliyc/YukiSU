package org.rouyashiki.yukisu.data.susfs

import org.json.JSONArray
import org.json.JSONObject

enum class SusfsCapabilityState { Available, Unavailable, Unknown }

private fun priorityUidCapability(
    protocol: String,
    features: List<String>,
    advertised: Boolean,
): SusfsCapabilityState = when {
    protocol == "not_detected" -> SusfsCapabilityState.Unavailable
    protocol != "compatible" -> SusfsCapabilityState.Unknown
    "CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER" !in features -> SusfsCapabilityState.Unavailable
    advertised -> SusfsCapabilityState.Available
    else -> SusfsCapabilityState.Unknown
}

/**
 * SUSFS provider capabilities advertised by the kernel/ksud status payload.
 */
data class SusfsCapabilities(
    val hideMounts: Boolean = false,
    val logging: Boolean = false,
    val avcSpoof: Boolean = false,
    val avcSpoofUnconfirmed: Boolean = false,
    val uname: Boolean = false,
    val cmdline: Boolean = false,
    val path: Boolean = false,
    val map: Boolean = false,
    val dynamicKstat: Boolean = false,
    val fullClone: Boolean = false,
    val staticKstat: Boolean = false,
    val staticKstatFields: List<String> = emptyList(),
    val redirect: Boolean = false,
    val redirectUidSchemes: List<Int> = emptyList(),
    val hiddenModules: Boolean = false,
    val mountPrefixes: Boolean = false,
    val priorityUidFilter: Boolean = false,
)

/** A receipt from the SUSFS control layer, not an inventory of kernel rules. */
data class SusfsApplyReport(
    val status: String,
    val applied: List<String>,
    val failures: Map<String, String>,
    val skipped: Map<String, String>,
    val deferred: List<String>,
    val pendingReboot: List<String>,
) {
    companion object {
        fun parse(text: String): SusfsApplyReport {
            val json = runCatching { JSONObject(text) }.getOrNull()
                ?: return SusfsApplyReport(text, emptyList(), emptyMap(), emptyMap(), emptyList(), emptyList())
            fun strings(key: String): List<String> =
                json.optJSONArray(key)?.let { array ->
                    List(array.length()) { array.getString(it) }
                }.orEmpty()
            val failures = json.optJSONObject("failures")
            val skipped = json.optJSONObject("skipped")
            return SusfsApplyReport(
                status = json.optString("status", json.optString("management", text.trim())),
                applied = strings("applied"),
                failures = failures?.keys()?.asSequence()?.associateWith { failures.getString(it) }.orEmpty(),
                skipped = skipped?.let { values ->
                    values.keys().asSequence().associateWith { values.getString(it) }
                }.orEmpty(),
                deferred = strings("deferred"),
                pendingReboot = strings("pending_reboot"),
            )
        }
    }
}

/** Parsed SUSFS status reported by `ksud susfs status`. */
data class SusfsStatus(
    val protocol: String = "probing",
    val version: String = "",
    val implementation: String = "unknown",
    val variant: String = "",
    val audited: Boolean = true,
    val features: List<String> = emptyList(),
    val procNodes: List<String> = emptyList(),
    val management: String = "saved",
    val configured: Boolean = true,
    val automatic: Boolean = false,
    val ownership: String = "unknown",
    val pendingOwner: String? = null,
    val switchReady: Boolean = false,
    val staticKstatSupported: Boolean = false,
    val capabilities: SusfsCapabilities = SusfsCapabilities(),
    val receipt: SusfsApplyReport? = null,
    val schema1BackupAvailable: Boolean = false,
    val unameApplied: Boolean = false,
    val unameScheduled: Boolean = false,
    val unameUncertain: Boolean = false,
    val error: String? = null,
) {
    val detected get() = protocol == "compatible" || protocol == "unknown_protocol"
    val writable
        get() = protocol == "compatible" && error == null && ownership == "builtin" && pendingOwner == null
    val canImport get() = protocol == "compatible" && ownership == "builtin" && pendingOwner == null
    val priorityUidState: SusfsCapabilityState
        get() = priorityUidCapability(protocol, features, capabilities.priorityUidFilter)

    fun showPriorityUidFilter(hasSaved: Boolean) =
        hasSaved || priorityUidState == SusfsCapabilityState.Available

    fun supports(feature: String) =
        protocol == "compatible" && "CONFIG_KSU_SUSFS_$feature" in features

    fun proc(node: String) = protocol == "compatible" && node in procNodes

    companion object {
        fun parse(text: String): SusfsStatus {
            val json = JSONObject(text)
            val detection = json.getJSONObject("detection")
            val ownership = json.optJSONObject("ownership")
            val ownershipValid = ownership != null && ownership.has("mode") && ownership.has("pending") &&
                (ownership.isNull("pending") ||
                    ownership.optJSONObject("pending")?.optString("target") in setOf("builtin", "external"))

            fun strings(key: String): List<String> {
                val array = detection.getJSONArray(key)
                return List(array.length()) { array.getString(it) }
            }

            fun integers(array: JSONArray?) =
                array?.let { values -> List(values.length()) { values.getInt(it) } }.orEmpty()

            val features = strings("features")
            val procNodes = strings("proc_nodes")
            val implementation = detection.getString("implementation")
            val variant = detection.getString("variant")
            val protocol = detection.getString("status")
            val legacyStatic = json.optBoolean("static_kstat_supported", false)
            val capability = json.optJSONObject("capabilities")
            fun enabled(name: String, legacy: Boolean) =
                if (capability == null) legacy else capability.optBoolean(name, legacy)

            val staticFields = capability?.let { c ->
                val arr = c.optJSONArray("static_kstat_fields")
                arr?.let { fields -> List(fields.length()) { fields.getString(it) } }
            }.orEmpty().ifEmpty { if (legacyStatic) listOf("size", "ctime_sec") else emptyList() }

            val redirectSchemes =
                integers(capability?.optJSONArray("redirect_uid_schemes")).filter { it in 0..4 }
            val redirect = enabled(
                "redirect",
                protocol == "compatible" && "CONFIG_KSU_SUSFS_OPEN_REDIRECT" in features,
            )
            val staticKstat = enabled("static_kstat", legacyStatic)

            return SusfsStatus(
                protocol = protocol,
                version = detection.getString("version"),
                implementation = implementation,
                variant = variant,
                audited = detection.optBoolean("audited", true),
                features = features,
                procNodes = procNodes,
                management = json.getString("management"),
                automatic = json.getBoolean("automatic"),
                configured = json.optBoolean("configured", true),
                ownership = if (ownershipValid) ownership.optString("mode") else "unknown",
                pendingOwner = if (ownershipValid)
                    ownership.optJSONObject("pending")?.optString("target") else null,
                switchReady = ownershipValid && json.optBoolean("switch_ready", false),
                staticKstatSupported = staticKstat,
                capabilities = SusfsCapabilities(
                    priorityUidFilter = capability?.optBoolean("priority_uid_filter") == true,
                    hideMounts = enabled("hide_mounts",
                        protocol == "compatible" && "CONFIG_KSU_SUSFS_SUS_MOUNT" in features),
                    logging = enabled("logging",
                        protocol == "compatible" && "CONFIG_KSU_SUSFS_ENABLE_LOG" in features),
                    avcSpoof = enabled("avc_spoof",
                        protocol == "compatible" && "susfs_avc_spoof" in procNodes),
                    avcSpoofUnconfirmed = protocol == "compatible" &&
                        capability?.optBoolean("avc_spoof_unconfirmed") == true,
                    uname = enabled("uname",
                        protocol == "compatible" && "CONFIG_KSU_SUSFS_SPOOF_UNAME" in features),
                    cmdline = enabled("cmdline",
                        protocol == "compatible" &&
                            "CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG" in features),
                    path = enabled("path",
                        protocol == "compatible" && "CONFIG_KSU_SUSFS_SUS_PATH" in features),
                    map = enabled("map",
                        protocol == "compatible" && "CONFIG_KSU_SUSFS_SUS_MAP" in features),
                    dynamicKstat = enabled("dynamic_kstat",
                        protocol == "compatible" && "CONFIG_KSU_SUSFS_SUS_KSTAT" in features),
                    fullClone = enabled("full_clone",
                        protocol == "compatible" && "CONFIG_KSU_SUSFS_SUS_KSTAT" in features &&
                            ("susfs_kstat" in procNodes || variant in setOf("GKI", "NON-GKI"))),
                    staticKstat = staticKstat,
                    staticKstatFields = staticFields,
                    redirect = redirect,
                    redirectUidSchemes = when {
                        !redirect -> emptyList()
                        capability == null -> listOf(0, 1, 2)
                        else -> redirectSchemes
                    },
                    hiddenModules = enabled("hidden_modules",
                        protocol == "compatible" && "susfs_hide_modules" in procNodes),
                    mountPrefixes = enabled("mount_prefixes",
                        protocol == "compatible" && "susfs_hide_mounts" in procNodes),
                ),
                receipt = json.optJSONObject("receipt")?.let { SusfsApplyReport.parse(it.toString()) },
                schema1BackupAvailable = json.optBoolean("schema1_backup_available", false),
                unameApplied = json.optBoolean("uname_applied", false),
                unameScheduled = json.optBoolean("uname_scheduled", false),
                unameUncertain = json.optBoolean("uname_uncertain", false),
                error = if (json.isNull("config_error")) null else json.getString("config_error"),
            )
        }
    }
}
