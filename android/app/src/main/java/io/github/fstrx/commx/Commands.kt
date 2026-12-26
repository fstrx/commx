package io.github.fstrx.commx

/** Slash commands from the input box, same as the desktop TUI. */
sealed interface Cmd {
    data class Say(val text: String, val ttlSecs: Long? = null) : Cmd
    data class AliasNew(val name: String, val ephemeral: Boolean) : Cmd
    data class AliasUse(val name: String) : Cmd
    data object AliasList : Cmd
    data object Unlock : Cmd
    data class RoomNew(val name: String, val anyMember: Boolean, val grace: Long, val opts: RoomOpts = RoomOpts()) : Cmd
    data class RoomLock(val locked: Boolean) : Cmd
    data class Kick(val name: String, val ban: Boolean) : Cmd
    data class Approve(val name: String, val allow: Boolean) : Cmd
    data object Who : Cmd
    data class Verify(val name: String, val confirm: Boolean) : Cmd
    data object Doctor : Cmd
    data class Dm(val label: String) : Cmd
    data object Invite : Cmd
    data object InvitePassword : Cmd
    data object InviteRevoke : Cmd
    data class Join(val code: String) : Cmd
    data class Nuke(val all: Boolean) : Cmd
    data object Files : Cmd
    data object SendFile : Cmd
    data class Save(val no: Int) : Cmd
    data class Cancel(val no: Int) : Cmd
    data object Call : Cmd
    data object Hangup : Cmd
    data object Mute : Cmd
    data object Ptt : Cmd
    data object Status : Cmd
    data object Help : Cmd
}

/** What a room can do beyond its kill switch. */
data class RoomOpts(
    val ttlSecs: Long? = null,
    val maxAgeSecs: Long? = null,
    val reconnect: Boolean = false,
    val approve: Boolean = false,
    val announceOnly: Boolean = false,
)

/** `90`, `30s`, `5m`, `2h` or `1d`, in seconds. */
fun duration(s: String): Long? {
    val unit = when (s.lastOrNull()) { 's' -> 1L; 'm' -> 60L; 'h' -> 3600L; 'd' -> 86400L; else -> null }
    val n = (if (unit == null) s else s.dropLast(1)).toLongOrNull() ?: return null
    return if (n in 0..100_000_000) n * (unit ?: 1) else null
}

val HELP = listOf(
    "Long-press a message to reply, react, edit, copy or delete it",
    "/alias new <name> [--ephemeral]   ·   /alias use <name>   ·   /aliases   ·   /unlock",
    "/room new <name> [--any-member] [--grace 30s] [--ttl 5m] [--max-age 2h] [--reconnect] [--approve] [--announce]",
    "/dm <label>   ·   /room lock|open   ·   /approve <name>   ·   /deny <name>   ·   /kick <name>   ·   /ban <name>",
    "/who   ·   /verify <name> [ok]   ·   /ttl 30s <text> (disappears)   ·   /doctor",
    "/invite   ·   /invite pw (reusable, password)   ·   /invite revoke   ·   /join <cx1:...|cx2:...>",
    "/send (pick a file)   ·   /files   ·   /save <n>   ·   /cancel <n>",
    "/call   ·   /hangup   ·   /mute   ·   /ptt (hold the talk button)",
    "/nuke (this room)   ·   /nuke all   ·   /status",
)

fun parseCmd(input: String): Result<Cmd> {
    val t = input.trim()
    if (!t.startsWith("/")) return Result.success(Cmd.Say(t))
    val w = t.split(Regex("\\s+"))
    val rest = w.drop(1)
    fun usage(u: String) = Result.failure<Cmd>(IllegalArgumentException("usage: $u"))
    return when (w[0]) {
        "/help", "/h" -> Result.success(Cmd.Help)
        "/status", "/fp" -> Result.success(Cmd.Status)
        "/unlock" -> Result.success(Cmd.Unlock)
        "/aliases" -> Result.success(Cmd.AliasList)
        "/alias" -> when {
            rest.firstOrNull() == "list" -> Result.success(Cmd.AliasList)
            rest.size == 2 && rest[0] == "use" -> Result.success(Cmd.AliasUse(rest[1]))
            rest.size >= 2 && rest[0] == "new" ->
                Result.success(Cmd.AliasNew(rest[1], rest.drop(2).any { it == "--ephemeral" || it == "-e" }))
            else -> usage("/alias new <name> [--ephemeral] | use <name> | list")
        }
        "/room" -> when {
            rest == listOf("lock") -> Result.success(Cmd.RoomLock(true))
            rest == listOf("open") -> Result.success(Cmd.RoomLock(false))
            rest.firstOrNull() == "new" -> newRoom(rest.drop(1))
            else -> usage("/room new <name> [options] | lock | open")
        }
        "/kick" -> if (rest.size == 1) Result.success(Cmd.Kick(rest[0], false)) else usage("/kick <name>")
        "/ban" -> if (rest.size == 1) Result.success(Cmd.Kick(rest[0], true)) else usage("/ban <name>")
        "/approve" -> if (rest.size == 1) Result.success(Cmd.Approve(rest[0], true)) else usage("/approve <name>")
        "/deny" -> if (rest.size == 1) Result.success(Cmd.Approve(rest[0], false)) else usage("/deny <name>")
        "/who" -> Result.success(Cmd.Who)
        "/verify" -> when {
            rest.size == 1 -> Result.success(Cmd.Verify(rest[0], false))
            rest.size == 2 && rest[1] == "ok" -> Result.success(Cmd.Verify(rest[0], true))
            else -> usage("/verify <name> [ok]")
        }
        "/doctor" -> Result.success(Cmd.Doctor)
        "/ttl" -> {
            val secs = rest.firstOrNull()?.let(::duration)?.takeIf { it > 0 }
            if (secs == null || rest.size < 2) usage("/ttl 30s <text>")
            else Result.success(Cmd.Say(t.substringAfter(rest[0]).trim(), secs))
        }
        "/dm" -> if (rest.isEmpty()) usage("/dm <label>") else Result.success(Cmd.Dm(rest.joinToString(" ")))
        "/invite" -> when (rest) {
            emptyList<String>() -> Result.success(Cmd.Invite)
            listOf("pw"), listOf("password") -> Result.success(Cmd.InvitePassword)
            listOf("revoke") -> Result.success(Cmd.InviteRevoke)
            else -> usage("/invite [pw|revoke]")
        }
        "/join" -> if (rest.size == 1) Result.success(Cmd.Join(inviteIn(rest[0]) ?: rest[0])) else usage("/join <cx1:...|cx2:...>")
        "/nuke" -> when (rest) {
            emptyList<String>() -> Result.success(Cmd.Nuke(false))
            listOf("all") -> Result.success(Cmd.Nuke(true))
            else -> usage("/nuke [all]")
        }
        "/files" -> Result.success(Cmd.Files)
        "/send" -> Result.success(Cmd.SendFile)
        "/save", "/cancel" -> {
            val no = rest.singleOrNull()?.trimStart('#')?.toIntOrNull()
            if (no == null) usage("${w[0]} <n>")
            else Result.success(if (w[0] == "/save") Cmd.Save(no) else Cmd.Cancel(no))
        }
        "/call", "/vc" -> Result.success(Cmd.Call)
        "/hangup", "/leave" -> Result.success(Cmd.Hangup)
        "/mute", "/unmute" -> Result.success(Cmd.Mute)
        "/ptt" -> Result.success(Cmd.Ptt)
        else -> Result.failure(IllegalArgumentException("unknown command ${w[0]} (try /help)"))
    }
}

private fun newRoom(args: List<String>): Result<Cmd> {
    fun fail(m: String) = Result.failure<Cmd>(IllegalArgumentException(m))
    var any = false
    var grace = 15L
    var opts = RoomOpts()
    val name = mutableListOf<String>()
    val it = args.iterator()
    while (it.hasNext()) {
        val a = it.next()
        when (a) {
            "--any-member", "--any" -> any = true
            "--host-only" -> any = false
            "--reconnect" -> opts = opts.copy(reconnect = true)
            "--approve" -> opts = opts.copy(approve = true)
            "--announce" -> opts = opts.copy(announceOnly = true)
            "--grace", "--ttl", "--max-age" -> {
                val secs = (if (it.hasNext()) duration(it.next()) else null) ?: return fail("$a needs a time, like 30s, 5m or 2h")
                when (a) {
                    "--grace" -> grace = secs
                    "--ttl" -> opts = opts.copy(ttlSecs = secs)
                    else -> opts = opts.copy(maxAgeSecs = secs)
                }
            }
            // A typo must not quietly become part of the name.
            else -> if (a.startsWith("--")) return fail("unknown option $a") else name += a
        }
    }
    return if (name.isEmpty()) fail("usage: /room new <name> [options]") else Result.success(Cmd.RoomNew(name.joinToString(" "), any, grace, opts))
}

/** The invite code in a `commx:` or browser link, or in plain text. */
fun inviteIn(s: String): String? = Regex("cx[12]:\\S+").find(s)?.value
