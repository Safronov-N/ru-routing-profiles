#!/usr/bin/env kotlin

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.math.BigInteger
import java.net.InetAddress
import java.nio.file.Files
import java.nio.file.Path
import java.util.BitSet

// Вход ограничен форматом, который пишет generate-stash.main.kts.
fun readPayload(name: String): List<String> {
    val lines = Files.readAllLines(Path.of("stash/rules/$name.yaml"))
    check(lines.size > 2 && lines.first().startsWith('#') && lines[1] == "payload:") { "Нет payload в $name" }
    return lines
        .drop(2)
        .map { line ->
            check(line.startsWith("  - '") && line.endsWith('\'')) { "Некорректная запись в $name" }
            line.substring(5, line.lastIndex)
        }
}

// MRS v1 (MetaCubeX/mihomo, rules/provider/mrs_converter.go). Все числа в big-endian.
fun DataOutputStream.writeBitmap(bits: BitSet) {
    val words = bits.toLongArray()
    writeLong(words.size.toLong())
    words.forEach { writeLong(it) }
}

fun DataOutputStream.writeDomains(domains: List<String>) {
    // Для +.example.org нужны два ключа, для точного имени только один.
    val pattern = Regex("""(?:\+\.)?[a-z0-9_-]+(?:\.[a-z0-9_-]+)*""")
    val keys = sortedSetOf<String>()
    for (entry in domains) {
        check(entry.length <= 255 && pattern.matches(entry)) { "Неподдерживаемый домен MRS: $entry" }
        keys.add(entry.reversed())
        if (entry.startsWith("+.")) keys.add(entry.drop(2).reversed())
    }
    val sorted = keys.toList()
    val terminals = BitSet()
    val branches = BitSet()
    val labels = ByteArrayOutputStream()
    val queue = ArrayDeque<IntRange>()
    queue.addLast(sorted.indices)
    var depth = 0
    var node = 0
    // Обход дерева суффиксов в ширину. На ребро приходится нулевой бит, на конец узла единица.
    while (queue.isNotEmpty()) {
        repeat(queue.size) {
            val range = queue.removeFirst()
            var start = range.first
            if (sorted[start].length == depth) {
                terminals.set(node)
                start++
            }
            while (start <= range.last) {
                val label = sorted[start][depth]
                var next = start + 1
                while (next <= range.last && sorted[next][depth] == label) next++
                labels.write(label.code)
                queue.addLast(start until next)
                start = next
            }
            branches.set(node + labels.size())
            node++
        }
        depth++
    }
    writeBitmap(terminals)
    writeBitmap(branches)
    writeLong(labels.size().toLong())
    labels.writeTo(this)
}

data class AddressRange(val first: BigInteger, val last: BigInteger)

fun mergeRanges(cidrs: List<String>, ipv6: Boolean): List<AddressRange> {
    val bits = if (ipv6) 128 else 32
    val literal = if (ipv6) Regex("[0-9a-fA-F:]+") else Regex("""[0-9]{1,3}(?:\.[0-9]{1,3}){3}""")
    val ranges =
        cidrs
            .filter { (':' in it) == ipv6 }
            .map { cidr ->
                val host = cidr.substringBefore('/')
                val prefix = cidr.substringAfter('/').toInt()
                check(prefix in 0..bits && literal.matches(host)) { "Неверная сеть: $cidr" }
                val bytes = InetAddress.getByName(host).address
                val size = BigInteger.ONE.shiftLeft(bits - prefix)
                val first = BigInteger(1, bytes)
                check(bytes.size * 8 == bits && first.mod(size) == BigInteger.ZERO) { "Неверная сеть: $cidr" }
                AddressRange(first, first + size - BigInteger.ONE)
            }
            .sortedBy { it.first }
    val merged = mutableListOf<AddressRange>()
    for (range in ranges) {
        val prev = merged.lastOrNull()
        if (prev != null && range.first <= prev.last + BigInteger.ONE) {
            merged[merged.lastIndex] = AddressRange(prev.first, maxOf(prev.last, range.last))
        } else {
            merged.add(range)
        }
    }
    return merged
}

fun DataOutputStream.writeRanges(cidrs: List<String>) {
    val v4 = mergeRanges(cidrs, ipv6 = false)
    val v6 = mergeRanges(cidrs, ipv6 = true)
    writeLong((v4.size + v6.size).toLong())
    // Порядок netip.Addr. Сначала IPv4 в представлении ::ffff:a.b.c.d, затем IPv6.
    for (range in v4) {
        for (ip in listOf(range.first, range.last)) {
            writeLong(0)
            writeInt(0xffff)
            writeInt(ip.toInt())
        }
    }
    for (range in v6) {
        for (ip in listOf(range.first, range.last)) {
            writeLong(ip.shiftRight(64).toLong())
            writeLong(ip.toLong())
        }
    }
}

fun encodeMrs(entries: List<String>, behavior: String): ByteArray {
    val domain = behavior == "domain"
    check(domain || behavior == "ipcidr")
    val raw = ByteArrayOutputStream()
    DataOutputStream(raw).use { output ->
        output.writeInt(0x4d525301)
        output.writeByte(if (domain) 0 else 1)
        output.writeLong(entries.size.toLong())
        output.writeLong(0L) // Нет дополнительных метаданных.
        output.writeByte(1)
        if (domain) output.writeDomains(entries) else output.writeRanges(entries)
    }
    // Ограничиваем окно Zstandard одним МиБ, как в режиме экономии памяти Clash для Apple.
    val tmp = Files.createTempFile("clash-", ".mrs")
    try {
        val process =
            ProcessBuilder("zstd", "-q", "-T1", "-5", "--zstd=wlog=20", "-c")
                .redirectOutput(tmp.toFile())
                .redirectError(ProcessBuilder.Redirect.INHERIT)
                .start()
        process.outputStream.use { raw.writeTo(it) }
        check(process.waitFor() == 0 && Files.size(tmp) > 0) { "Не удалось сжать $behavior в MRS" }
        return Files.readAllBytes(tmp)
    } finally {
        Files.deleteIfExists(tmp)
    }
}

val base = "https://raw.githubusercontent.com/Safronov-N/ru-routing-profiles/main"
val directory = Path.of("clash")
val template = Files.readString(directory.resolve("routing.yaml"))
val providers = mapOf("proxy-refilter-domain" to "domain", "direct-ip" to "ipcidr")
val outputs = linkedMapOf<Path, ByteArray>()
var profile = template
for ((name, behavior) in providers) {
    val prefix = "  ru-$name:\n    type: http\n    behavior: $behavior\n    format: "
    val source = "${prefix}yaml\n    url: $base/stash/rules/$name.yaml\n"
    val target = "${prefix}mrs\n    url: $base/clash/rules/$name.mrs\n"
    check(profile.indexOf(source) >= 0 && profile.indexOf(source) == profile.lastIndexOf(source)) {
        "В clash/routing.yaml ожидался один HTTP-набор ru-$name с типом $behavior"
    }
    profile = profile.replace(source, target)
    val entries = readPayload(name)
    val bytes = encodeMrs(entries, behavior)
    outputs[directory.resolve("rules/$name.mrs")] = bytes
    println("Clash ru-$name: ${entries.size} записей, ${bytes.size} байт MRS")
}
Files.createDirectories(directory.resolve("rules"))
outputs.forEach { (path, bytes) -> Files.write(path, bytes) }
val notice = "# Сгенерировано scripts/generate-clash.main.kts из clash/routing.yaml. Не редактировать вручную.\n"
Files.writeString(directory.resolve("routing-iphone.yaml"), "$notice$profile")
println("Создана схема clash/routing-iphone.yaml")
