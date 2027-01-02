#!/usr/bin/env kotlin

import java.io.DataInputStream
import java.math.BigInteger
import java.net.InetAddress
import java.nio.file.Files
import java.nio.file.Path
import java.util.ArrayDeque
import java.util.BitSet

fun DataInputStream.readBitmap(maxBits: Int): BitSet {
    val size = readLong()
    check(size in 1L..(maxBits + 63L) / 64) { "Некорректная длина битовой карты MRS" }
    val bits = BitSet.valueOf(LongArray(size.toInt()) { readLong() })
    check((bits.length() + 63L) / 64 == size) { "Лишние слова в битовой карте MRS" }
    return bits
}

fun DataInputStream.verifyDomains(payload: List<String>) {
    // В MRS суффикс +.example.com представлен двумя путями для домена и его поддоменов.
    val expected = payload.toMutableSet()
    payload
        .filter { it.startsWith("+.") }
        .forEach { expected.add(it.removePrefix("+.")) }
    val maxEdges = expected.sumOf { it.length }
    val maxLength = expected.maxOf { it.length }
    val leaves = readBitmap(maxEdges + 1)
    val branches = readBitmap(2 * maxEdges + 1)
    val edges = Math.toIntExact(readLong())
    check(edges in 1..maxEdges && leaves.length() == edges + 1 && branches.length() == 2 * edges + 1) {
        "Длины битовых карт и меток MRS не согласованы"
    }

    // Обход в ширину. Нулевые биты задают рёбра, единица завершает список детей узла.
    val queue = ArrayDeque<String>()
    queue.add("")
    var bit = 0
    var node = 0
    while (queue.isNotEmpty()) {
        val name = queue.removeFirst()
        check(node <= edges && name.length <= maxLength) { "Превышен размер дерева MRS" }
        if (leaves[node]) check(expected.remove(name)) { "Лишнее или повторное имя MRS: $name" }
        check(leaves[node] || !branches[bit]) { "Пустая ветвь MRS: $name" }
        var previous = 0
        while (!branches[bit++]) {
            val label = readUnsignedByte()
            check(label in (previous + 1)..127) { "Нарушен порядок меток MRS: $name" }
            queue.add(label.toChar() + name)
            previous = label
        }
        node++
    }
    check(node == edges + 1 && bit == branches.length()) { "Недостижимые узлы MRS" }
    check(expected.isEmpty()) { "В MRS отсутствует ${expected.first()}" }
}

// IPv4 предшествует IPv6, в том числе адресу ::1. JDK распознаёт IPv4 в записи ::ffff:a.b.c.d.
fun InetAddress.sortKey(): BigInteger =
    if (address.size == 4) BigInteger(1, address) else BigInteger(1, address).setBit(128)

fun DataInputStream.readIp(): BigInteger = InetAddress.getByAddress(ByteArray(16).also { readFully(it) }).sortKey()

fun verifyNetworks(input: DataInputStream, payload: List<String>) {
    val ranges =
        payload
            .map { cidr ->
                val host = cidr.substringBefore('/')
                val octets = host.split('.')
                check(':' in host || octets.size == 4 && octets.all { octet ->
                    octet.all { it in '0'..'9' } && octet.toIntOrNull() in 0..255
                }) {
                    "Вместо IP-адреса указано имя: $host"
                }
                val address = InetAddress.getByName(host)
                val width = address.address.size * 8
                val prefix = cidr.substringAfter('/').toInt()
                check(prefix in 0..width) { "Некорректная длина префикса $cidr" }
                val size = BigInteger.ONE.shiftLeft(width - prefix)
                val first = address.sortKey().andNot(size - BigInteger.ONE)
                first..(first + size - BigInteger.ONE)
            }
            .sortedBy { it.start }
    val merged = mutableListOf<ClosedRange<BigInteger>>()
    for (range in ranges) {
        val last = merged.lastOrNull()
        if (last == null || range.start > last.endInclusive + BigInteger.ONE) {
            merged.add(range)
        } else {
            merged[merged.lastIndex] = last.start..maxOf(last.endInclusive, range.endInclusive)
        }
    }
    check(input.readLong() == merged.size.toLong()) { "Не совпадает число диапазонов MRS" }
    merged.forEachIndexed { index, range ->
        check(input.readIp() == range.start && input.readIp() == range.endInclusive) {
            "Нарушено покрытие IP или порядок диапазонов MRS, индекс $index"
        }
    }
}

fun verifyMrs(name: String, behavior: Int) {
    val lines =
        Files
            .readAllLines(Path.of("stash/rules/$name.yaml"))
            .filterNot { it.isBlank() || it.startsWith('#') }
    check(lines.size > 1 && lines.first() == "payload:") { "Пустой или некорректный $name.yaml" }
    val payload =
        lines
            .drop(1)
            .map { line ->
                check(line.startsWith("  - '") && line.endsWith("'")) { "Неожиданная запись $name.yaml: $line" }
                line.substring(5, line.lastIndex)
            }
    val file = "clash/rules/$name.mrs"
    val process =
        ProcessBuilder("zstd", "-dqc", file)
            .redirectError(ProcessBuilder.Redirect.INHERIT)
            .start()
    try {
        DataInputStream(process.inputStream.buffered()).use { input ->
            check(input.readInt() == 0x4d525301 && input.readUnsignedByte() == behavior) { "Неверный тип $file" }
            check(input.readLong() == payload.size.toLong()) { "Число правил $file не совпадает с YAML" }
            check(input.readLong() == 0L && input.readUnsignedByte() == 1) { "Неверная версия данных $file" }
            if (behavior == 0) input.verifyDomains(payload) else verifyNetworks(input, payload)
            check(input.read() == -1) { "Лишние данные в $file" }
        }
        check(process.waitFor() == 0) { "Не удалось распаковать $file" }
    } finally {
        process.destroy()
    }
    println("Clash: $file совпадает с YAML, проверено правил: ${payload.size}")
}

fun verifyProfile() {
    val base = "https://raw.githubusercontent.com/Safronov-N/ru-routing-profiles/main/clash/rules"
    val profile = Files.readString(Path.of("clash/routing.yaml"))
    val providers = mapOf("proxy-refilter-domain" to "domain", "direct-ip" to "ipcidr")
    for ((name, behavior) in providers) {
        val header = "  ru-$name:\n    type: http\n    behavior: $behavior\n"
        val source = "    format: mrs\n    url: $base/$name.mrs\n"
        check(header + source in profile) {
            "В clash/routing.yaml ожидался набор ru-$name в формате MRS ($behavior)"
        }
    }
    val rules = profile.lines()
    check(rules.count { it.trim() == "format: mrs" } == providers.size) { "Неверное число наборов MRS" }
    check("  - 'RULE-SET,ru-proxy-refilter-domain,RU-VPS'" in rules) { "Нет маршрута Re-filter через RU-VPS" }
    check("  - 'RULE-SET,ru-direct-ip,DIRECT'" in rules) { "Нет маршрута DIRECT для ru-direct-ip" }
}

verifyProfile()
verifyMrs("proxy-refilter-domain", 0)
verifyMrs("direct-ip", 1)
