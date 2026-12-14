package org.rouyashiki.yukisu.data.susfs

import org.json.JSONArray
import org.json.JSONObject

/**
 * Local JSON helpers for the SUSFS Manager. The on-disk wire schema matches the
 * ksud `susfs` control layer: rule kind is stored under `type`, settings under
 * `settings`, rules under `rules`. Validation here is a first-pass sanity check;
 * the daemon performs the authoritative validation on import.
 */
object SusfsInputs {

    private const val MAX_RULES = 128
    private val APP_PATH_ROOTS = listOf("/data/media/0/Android/data", "/sdcard/Android/data")
    private val APP_PATH_PACKAGE = Regex("/Android/data/([^/]+)/?$")

    fun validPath(value: String): Boolean = value.startsWith("/") && value != "/" &&
        value.toByteArray(Charsets.UTF_8).size < 256 && !value.contains("//") &&
        value.none { it.isWhitespace() || it.isISOControl() } &&
        value.split('/').none { it == "." || it == ".." }

    fun validText(value: String, capacity: Int): Boolean = value.isNotBlank() &&
        value.toByteArray(Charsets.UTF_8).size < capacity && value.none(Char::isISOControl)

    fun validCmdline(value: String): Boolean = value.isNotBlank() &&
        value.toByteArray(Charsets.UTF_8).size < 8192 &&
        value.none { it.isISOControl() && it != '\n' && it != '\t' }

    fun validStaticKstatValue(field: String, value: String): Boolean {
        val number = value.toLongOrNull() ?: return false
        return when (field) {
            "ino", "dev" -> number >= 0
            "nlink" -> number in 0..0xffff_ffffL
            "size", "blocks", "blksize" -> number >= 0
            "atime_nsec", "mtime_nsec", "ctime_nsec" -> number in 0..999_999_999L
            "atime_sec", "mtime_sec", "ctime_sec" -> true
            else -> false
        }
    }

    fun batchRules(
        kind: String,
        text: String,
        uidScheme: Int = 0,
        looping: Boolean = false,
        uidSchemes: Set<Int> = setOf(0, 1, 2),
    ): List<JSONObject> {
        require(kind in setOf("path", "map", "redirect")) { "Batch entry is unsupported for this rule type" }
        require(kind != "redirect" || uidScheme in uidSchemes) { "Select a verified redirect scope" }
        val lines = text.lineSequence().map(String::trim).filter(String::isNotEmpty).toList()
        require(lines.isNotEmpty()) { "Enter at least one rule" }
        require(lines.size <= MAX_RULES) { "Too many rules" }
        val paths = mutableSetOf<String>()
        return lines.map { line ->
            val path: String
            val destination: String?
            if (kind == "redirect") {
                val parts = line.split(Regex("\\s+->\\s+"), limit = 2)
                require(parts.size == 2) { "Redirect rules must use source -> destination" }
                path = parts[0]
                destination = parts[1]
            } else {
                path = line
                destination = null
            }
            require(validPath(path)) { "Invalid path: $path" }
            require(paths.add(path)) { "Duplicate path: $path" }
            if (destination == null) {
                JSONObject().put("type", kind).put("path", path)
                    .apply { if (kind == "path") put("looping", looping) }
            } else {
                require(validPath(destination) && destination != path) { "Invalid redirect: $line" }
                JSONObject().put("type", kind).put("path", path)
                    .put("destination", destination).put("uid_scheme", uidScheme)
            }
        }
    }

    fun appPathRules(packageName: String): List<JSONObject> = APP_PATH_ROOTS.map { root ->
        JSONObject().put("type", "path").put("path", "$root/$packageName").put("looping", false)
    }

    fun appPathPackages(config: JSONObject): Set<String> {
        val rules = config.optJSONArray("rules") ?: return emptySet()
        return (0 until rules.length()).mapNotNull { index ->
            rules.optJSONObject(index)?.takeIf { it.optString("type") == "path" }?.optString("path")
                ?.let { APP_PATH_PACKAGE.find(it)?.groupValues?.get(1) }
        }.toSet()
    }

    fun remainingRules(config: JSONObject): Int =
        MAX_RULES - (config.optJSONArray("rules")?.length() ?: 0)

    fun addRules(config: JSONObject, additions: List<JSONObject>) {
        val rules = config.getJSONArray("rules")
        require(rules.length() + additions.size <= MAX_RULES) { "Too many rules" }
        val identities = (0 until rules.length()).map {
            val rule = rules.getJSONObject(it)
            rule.getString("type") to rule.getString("path")
        }.toMutableSet()
        additions.forEach { rule ->
            require(identities.add(rule.getString("type") to rule.getString("path"))) {
                "Rule already exists: ${rule.getString("path")}"
            }
        }
        additions.forEach { rules.put(it) }
    }

    /** Match the entry by JSON identity, never by a stale screen index. */
    fun replaceRule(config: JSONObject, original: String?, replacement: JSONObject?) {
        val rules = config.getJSONArray("rules")
        if (original == null) {
            requireNotNull(replacement)
            rules.put(replacement)
            return
        }
        val expected = JSONObject(original)
        val index = (0 until rules.length()).firstOrNull {
            sameJson(rules.getJSONObject(it), expected)
        } ?: error("Saved rule no longer matches")
        if (replacement == null) {
            rules.remove(index)
        } else {
            rules.put(index, replacement)
        }
    }

    fun ruleIdentity(rule: JSONObject): String =
        rule.getString("type") + ":" + rule.getString("path")

    private fun sameJson(left: Any?, right: Any?): Boolean = when {
        left is JSONObject && right is JSONObject -> left.length() == right.length() &&
            left.keys().asSequence().all { right.has(it) && sameJson(left.get(it), right.get(it)) }
        left is JSONArray && right is JSONArray -> left.length() == right.length() &&
            (0 until left.length()).all { sameJson(left.get(it), right.get(it)) }
        else -> left == right
    }
}
