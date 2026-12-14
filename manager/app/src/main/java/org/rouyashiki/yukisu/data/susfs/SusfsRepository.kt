package org.rouyashiki.yukisu.data.susfs

import com.topjohnwu.superuser.Shell
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.rouyashiki.yukisu.ksu.KsuPaths
import org.rouyashiki.yukisu.ui.util.getRootShell

/**
 * Bridge between the SUSFS Manager UI and the ksud `susfs` subcommand group.
 * Only fixed subcommands are forwarded; imported JSON travels through stdin,
 * never as executable shell text.
 */
interface SusfsDataSource {
    suspend fun status(): SusfsStatus
    suspend fun export(): String
    suspend fun preview(text: String): String
    suspend fun save(text: String)
    suspend fun apply(): String
    suspend fun switchOwnership(target: String)
    suspend fun confirmOwnership()
    suspend fun cancelOwnership()
    suspend fun restoreSchema1()
}

class SusfsRepository : SusfsDataSource {

    private fun ksudPath(): String = KsuPaths.KSUD_BIN

    private fun shellQuote(value: String): String =
        "'" + value.replace("'", "'\\''") + "'"

    private suspend fun command(action: String, input: String? = null): String =
        withContext(Dispatchers.IO) {
            require(action in setOf(
                "status", "export", "preview", "import", "apply",
                "switch builtin", "switch external",
                "confirm-switch", "cancel-switch", "restore-schema1",
            ))
            require(input == null || input.toByteArray().size <= 128 * 1024)

            val shell: Shell = getRootShell()
            val invocation = "${shellQuote(ksudPath())} susfs $action"
            val full = if (input == null) {
                invocation
            } else {
                "printf '%s' ${shellQuote(input)} | $invocation"
            }

            val stdout = ArrayList<String>()
            val stderr = ArrayList<String>()
            val result = shell.newJob().add(full).to(stdout, stderr).exec()
            if (!result.isSuccess) {
                throw IllegalStateException(
                    stderr.joinToString("\n").ifEmpty { "SUSFS command failed (${result.code})" }
                )
            }
            stdout.joinToString("\n").trim()
        }

    override suspend fun status(): SusfsStatus = SusfsStatus.parse(command("status"))

    override suspend fun export(): String = command("export")

    override suspend fun preview(text: String): String = command("preview", text)

    override suspend fun save(text: String) = command("import", text)

    override suspend fun apply(): String = command("apply")

    override suspend fun switchOwnership(target: String) {
        command("switch $target")
    }

    override suspend fun confirmOwnership() = command("confirm-switch")

    override suspend fun cancelOwnership() = command("cancel-switch")

    override suspend fun restoreSchema1() = command("restore-schema1")
}
