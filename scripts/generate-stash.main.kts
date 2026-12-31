#!/usr/bin/env kotlin

import java.net.Inet6Address
import java.net.InetAddress
import java.net.URI
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale

data class StashProvider(
    val name: String,
    val fileName: String,
    val behavior: String,
    val payload: List<String>,
    val inlineRules: List<String>
)

fun activeLines(path: Path): List<String> =
    Files
        .readAllLines(path)
        .map { it.trim() }
        .filter { it.isNotEmpty() && !it.startsWith('#') }

fun yamlQuote(value: String): String = "'${value.replace("'", "''")}'"

fun stashPolicy(policy: String): String =
    when (policy) {
        "PROXY" -> "RU-VPS"
        "DIRECT" -> "DIRECT"
        else -> error("Неподдерживаемая политика: $policy")
    }

fun validateDomain(value: String) {
    check(value.length in 1..253 && value == value.lowercase(Locale.ROOT)) {
        "Некорректное имя домена: $value"
    }
    check(value.split('.').all { label ->
        label.length in 1..63 && !label.startsWith('-') && !label.endsWith('-') &&
            label.all { it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_' }
    }) { "Некорректная метка домена: $value" }
}

fun validateCidr(type: String, value: String) {
    val parts = value.split('/')
    check(parts.size == 2) { "Некорректный CIDR: $value" }
    val prefix = parts[1].toIntOrNull() ?: error("Некорректный префикс CIDR: $value")
    val address = parts[0]
    when (type) {
        "IP-CIDR" -> {
            val octets = address.split('.')
            check(prefix in 0..32 && octets.size == 4 && octets.all { octet ->
                octet.isNotEmpty() && octet.all { it in '0'..'9' } &&
                    (octet == "0" || !octet.startsWith('0')) &&
                    octet.toIntOrNull()?.let { it in 0..255 } == true
            }) { "Некорректный IPv4 CIDR: $value" }
        }
        "IP-CIDR6" -> {
            check(prefix in 0..128 && ':' in address && address.all {
                it in '0'..'9' || it.lowercaseChar() in 'a'..'f' || it == ':' || it == '.'
            }) { "Некорректный IPv6 CIDR: $value" }
            check(InetAddress.getByName(address) is Inet6Address) { "Некорректный IPv6 CIDR: $value" }
        }
        else -> error("Неизвестный тип IP-правила: $type")
    }
}

fun validateSpecialRule(type: String, value: String) {
    check(value.isNotBlank() && value.none { it.isWhitespace() || it.isISOControl() || it == ',' }) {
        "Некорректное правило $type: $value"
    }
    if (type == "DOMAIN-WILDCARD") {
        check(value.all { it in 'a'..'z' || it in '0'..'9' || it in ".-_*?" }) {
            "Неподдерживаемый wildcard: $value"
        }
    }
}

val expectedListNames =
    setOf(
        "PROXY_DOMAIN.list",
        "DIRECT_PRIORITY_DOMAIN.list",
        "PROXY_REFILTER_COMMUNITY.list",
        "PROXY_REFILTER_DOMAIN.list",
        "DIRECT_DOMAIN.list",
        "DIRECT_FOREIGN_DOMAIN.list",
        "DIRECT_IP.list"
    )
val repositoryBaseUrl = "https://raw.githubusercontent.com/Safronov-N/ru-routing-profiles/main"
val telegramIpProvider = "telegram-ip"
val outputDirectory = Path.of("stash")
val providers = linkedMapOf<String, StashProvider>()
val stashRules = mutableListOf<String>()
val directDownloads = activeLines(Path.of("data/stash-direct-downloads.list"))
check(directDownloads.isNotEmpty() && directDownloads.all {
    it.substringBefore(',') in setOf("DOMAIN", "DOMAIN-SUFFIX") && '.' in it
}) { "Для прямых загрузок нужны конкретные домены сервисов" }

fun loadProvider(url: String): StashProvider {
    val uri = URI.create(url)
    val listName = uri.path.substringAfterLast('/')
    check(listName in expectedListNames && url == "$repositoryBaseUrl/rules/$listName") {
        "Неизвестный источник RULE-SET: $url"
    }
    val sourcePath = Path.of("rules", listName)
    val sourceRules = activeLines(sourcePath).toMutableList()
    check(sourceRules.isNotEmpty()) { "Пустой список $sourcePath" }
    if (listName == "DIRECT_PRIORITY_DOMAIN.list") {
        // Переиспользуем приоритет и DNS существующего набора без дополнительного запроса.
        sourceRules.addAll(directDownloads)
    }
    val payload = mutableListOf<String>()
    val inlineRules = mutableListOf<String>()
    val behavior = if (listName == "DIRECT_IP.list") "ipcidr" else "domain"
    sourceRules.forEach { rule ->
        val parts = rule.split(',')
        check(parts.size == 2) { "В $sourcePath ожидалось правило без политики: $rule" }
        val (type, value) = parts
        when (type) {
            "DOMAIN", "DOMAIN-SUFFIX" -> {
                check(behavior == "domain") { "Доменное правило в IP-списке: $rule" }
                validateDomain(value)
                payload.add(if (type == "DOMAIN-SUFFIX") "+.$value" else value)
            }
            "DOMAIN-WILDCARD", "DOMAIN-KEYWORD" -> {
                check(behavior == "domain") { "Доменное правило в IP-списке: $rule" }
                validateSpecialRule(type, value)
                inlineRules.add(rule)
            }
            "IP-CIDR", "IP-CIDR6" -> {
                check(behavior == "ipcidr") { "IP-правило в доменном списке: $rule" }
                validateCidr(type, value)
                payload.add(value)
            }
            else -> error("Неподдерживаемое правило в $sourcePath: $rule")
        }
    }
    check(payload.isNotEmpty()) { "Пустой payload $sourcePath" }
    check(payload.size + inlineRules.size == sourceRules.size) { "Потеря правил $sourcePath" }
    check(payload.distinct().size == payload.size && inlineRules.distinct().size == inlineRules.size) {
        "Повторные правила в $sourcePath"
    }
    val stashPayload =
        when (listName) {
            "PROXY_DOMAIN.list" -> {
                // Сохраняем X и точки входа Private Relay через прокси независимо от Re-filter.
                val extra =
                    listOf("+.x.com", "+.twitter.com", "+.t.co", "+.twimg.com", "mask.icloud.com", "mask-h2.icloud.com")
                (payload + extra).distinct()
            }
            // Сохраняем приоритет PROXY выше национальной зоны и в nameserver-policy.
            "DIRECT_DOMAIN.list" -> (payload + "+.by").distinct()
            else -> payload
        }
    val slug =
        listName
            .removeSuffix(".list")
            .lowercase(Locale.ROOT)
            .replace('_', '-')
    return StashProvider("ru-$slug", "$slug.yaml", behavior, stashPayload, inlineRules)
}

var section = ""
var ruleSectionCount = 0
activeLines(Path.of("shadowrocket.conf")).forEach { line ->
    if (line.startsWith('[')) {
        check(line.endsWith(']')) { "Некорректная секция Shadowrocket: $line" }
        section = line
        if (section == "[Rule]") ruleSectionCount++
    } else if (section == "[Rule]") {
        check(stashRules.none { it.startsWith("MATCH,") }) { "Правило после FINAL: $line" }
        val parts = line.split(',')
        val type = parts.first()
        when (type) {
            "RULE-SET" -> {
                check(parts.size == 3) { "Некорректный RULE-SET: $line" }
                val provider = loadProvider(parts[1])
                check(providers.put(provider.name, provider) == null) {
                    "Повторная ссылка на RULE-SET: ${provider.name}"
                }
                val policy = stashPolicy(parts[2])
                // Внутри одного исходного списка все правила имеют одинаковую политику.
                provider.inlineRules.forEach { rule -> stashRules.add("$rule,$policy") }
                stashRules.add("RULE-SET,${provider.name},$policy")
                if (provider.name == "ru-proxy-domain") {
                    // Длинные номера хранилищ GitHub Actions должны совпасть раньше DIRECT для windows.net.
                    stashRules.add("""DOMAIN-REGEX,^productionresultssa\d+\.blob\.core\.windows\.net$,$policy""")
                }
            }
            "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-WILDCARD", "DOMAIN-KEYWORD" -> {
                check(parts.size == 3) { "Некорректное доменное правило: $line" }
                if (type in setOf("DOMAIN", "DOMAIN-SUFFIX")) {
                    validateDomain(parts[1])
                } else {
                    validateSpecialRule(type, parts[1])
                }
                // Пропускаем точный DIRECT, если его уже покрывает приоритетный набор Stash.
                val host = parts[1]
                val priority = providers["ru-direct-priority-domain"]
                if (type == "DOMAIN" && parts[2] == "DIRECT" && priority != null) {
                    val covered = priority.payload.any { entry ->
                        val domain = entry.removePrefix("+.")
                        host == domain || (entry.startsWith("+.") && host.endsWith(".$domain"))
                    }
                    if (covered) return@forEach
                }
                stashRules.add("$type,$host,${stashPolicy(parts[2])}")
            }
            "IP-CIDR", "IP-CIDR6" -> {
                check(parts.size in 3..4 && (parts.size == 3 || parts[3] == "no-resolve")) {
                    "Некорректное IP-правило: $line"
                }
                validateCidr(type, parts[1])
                val suffix = if (parts.size == 4) ",no-resolve" else ""
                stashRules.add("$type,${parts[1]},${stashPolicy(parts[2])}$suffix")
            }
            "GEOIP" -> {
                check(parts.size == 3 && parts[1] == "RU" && parts[2] == "DIRECT") {
                    "Неизвестное GEOIP-правило: $line"
                }
                // В Stash используем один проверяемый список RU. Базу Shadowrocket оставляем в его профиле.
            }
            "FINAL" -> {
                check(parts.size == 2) { "Некорректный FINAL: $line" }
                stashRules.add("MATCH,${stashPolicy(parts[1])}")
            }
            else -> error("Неподдерживаемое правило Shadowrocket: $line")
        }
    }
}
check(ruleSectionCount == 1 && stashRules.lastOrNull() == "MATCH,RU-VPS") {
    "Ожидалась одна секция [Rule], завершающаяся FINAL,PROXY"
}
check(providers.size == expectedListNames.size) { "Подключены не все ожидаемые списки: ${providers.keys}" }

val privateIpv6Ranges = listOf("::1/128", "fc00::/7", "fe80::/10")
val directIpProvider = checkNotNull(providers["ru-direct-ip"])
check(privateIpv6Ranges.all { it in directIpProvider.payload }) {
    "В DIRECT_IP отсутствуют ожидаемые локальные IPv6-сети"
}
val privateIpv6Rules = privateIpv6Ranges.map { range -> "IP-CIDR6,$range,DIRECT,no-resolve" }
val mdnsRules = listOf("IP-CIDR,224.0.0.251/32,DIRECT,no-resolve", "IP-CIDR6,ff02::fb/128,DIRECT,no-resolve")
val localDomainSuffixes = listOf("local", "home.arpa")
val localDomainRules = localDomainSuffixes.map { suffix -> "DOMAIN-SUFFIX,$suffix,DIRECT" }
val firstDomainIndex = stashRules.indexOfFirst { it.startsWith("DOMAIN") || it.startsWith("RULE-SET,") }
check(firstDomainIndex >= 0) { "Не найдена доменная фаза Stash" }
// Stash может обслуживать IPv6 независимо от ipv6=false в исходном Shadowrocket-профиле.
val localRules = (privateIpv6Rules + mdnsRules + localDomainRules).filterNot { it in stashRules }
stashRules.addAll(firstDomainIndex, localRules)
val directIpIndex = stashRules.indexOf("RULE-SET,ru-direct-ip,DIRECT")
check(directIpIndex >= 0) { "Не найдено правило для российских IP" }
stashRules.add(directIpIndex, "RULE-SET,$telegramIpProvider,RU-VPS,no-resolve")

// follow-rule выбирает маршрут по адресу резолвера. Один адрес нельзя включать в обе группы.
val proxyDnsIps = listOf("1.1.1.1", "8.8.8.8")
val directDnsIps = listOf("77.88.8.8", "8.8.4.4")
check(proxyDnsIps.intersect(directDnsIps.toSet()).isEmpty()) { "Пересечение адресов DNS для RU-VPS и DIRECT" }
// Только встроенный MTProto. Для DoH ограничиваем прямой выход двумя адресами и TCP/443.
val serviceRules =
    listOf("PROTOCOL,MTPROTO,RU-VPS") +
        proxyDnsIps.map { "IP-CIDR,$it/32,RU-VPS,no-resolve" } +
        directDnsIps.map { "AND,((IP-CIDR,$it/32,no-resolve),(DST-PORT,443),(NETWORK,TCP)),DIRECT" }
stashRules.addAll(0, serviceRules)

val generatedFiles = linkedMapOf<Path, String>()
providers.values.forEach { provider ->
    generatedFiles[outputDirectory.resolve("rules").resolve(provider.fileName)] =
        buildString {
            appendLine("# Сгенерировано scripts/generate-stash.main.kts; не редактировать вручную.")
            appendLine("payload:")
            provider.payload.forEach { entry -> appendLine("  - ${yamlQuote(entry)}") }
        }
}

fun StringBuilder.appendProvider(name: String, behavior: String, format: String, url: String) {
    appendLine("  $name:")
    appendLine("    type: http")
    appendLine("    behavior: $behavior")
    appendLine("    format: $format")
    appendLine("    url: $url")
    appendLine("    path: ./rule-providers/$name.$format")
    appendLine("    interval: 21600")
}

fun renderOverride(): String =
    buildString {
        appendLine("# Сгенерировано из shadowrocket.conf и rules/*.list; не редактировать вручную.")
        appendLine("name: 'Independent RU Routing'")
        appendLine("desc: 'Stash 5.1+. Единственный сервер из подписки выбирается автоматически.'")
        appendLine("mode: rule")
        appendLine()
        appendLine("# REJECT исключает пустую группу, которую Stash трактует как DIRECT.")
        appendLine("proxy-groups:")
        appendLine("  - name: RU-VPS")
        appendLine("    type: select")
        appendLine("    include-all-proxies: true")
        appendLine("    proxies:")
        appendLine("      - REJECT")
        appendLine()
        // Stash добавляет узлы после REJECT. Выбираем единственный узел через локальный API приложения.
        appendLine("script-providers:")
        appendLine("  ru-select-vps:")
        appendLine("    payload: |")
        appendLine("      try {")
        appendLine("        const group = 'RU-VPS'")
        appendLine("        const { groups, decisions } = await \$stash.selectGroupDetails()")
        appendLine("        const members = groups[group]")
        appendLine("        if (Array.isArray(members) && members.length === 2 && members.includes('REJECT')) {")
        appendLine("          const node = members.find(name => name !== 'REJECT')")
        appendLine("          if (typeof node === 'string' && node.trim() && !(node in groups) &&")
        appendLine("              !/^(DIRECT|REJECT.*|PASS|COMPATIBLE|GLOBAL)$/i.test(node.trim()) &&")
        appendLine("              decisions[group] !== node) {")
        appendLine("            await \$stash.setSelectGroupPolicy(group, node)")
        appendLine("          }")
        appendLine("        }")
        appendLine("      } finally {")
        appendLine("        \$done()")
        appendLine("      }")
        appendLine("event:")
        appendLine("  script:")
        listOf("engine-started", "profile-reloaded").forEach { event ->
            appendLine("    - name: ru-select-vps")
            appendLine("      event: $event")
        }
        appendLine()
        appendLine("rule-providers:")
        providers.values.forEach { provider ->
            appendProvider(provider.name, provider.behavior, "yaml", "$repositoryBaseUrl/stash/rules/${provider.fileName}")
        }
        appendProvider(telegramIpProvider, "ipcidr", "text", "https://core.telegram.org/resources/cidr.txt")
        appendLine()
        appendLine("# Замена исключает перехват трафика прежними правилами подписки.")
        appendLine("rules: #!replace")
        stashRules.forEach { rule -> appendLine("  - ${yamlQuote(rule)}") }
    }
val stashOverride = renderOverride()
generatedFiles[outputDirectory.resolve("routing.stoverride")] = stashOverride
// Все ранее опубликованные ссылки обновляют одно и то же переопределение.
generatedFiles[outputDirectory.resolve("routing-single.stoverride")] = stashOverride
generatedFiles[Path.of("rules/Independent-RU-Routing.stoverride")] = stashOverride

val publicDnsServers = proxyDnsIps.map { "https://$it/dns-query" }
val directDnsServers = directDnsIps.map { "https://$it/dns-query" }
val dnsPolicies = linkedMapOf<String, List<String>>()
// Явные исключения перед первым набором правил сохраняют приоритет и в DNS.
stashRules
    .takeWhile { !it.startsWith("RULE-SET,") }
    .filter { it.startsWith("DOMAIN") && it !in localDomainRules }
    .forEach { rule ->
        val parts = rule.split(',')
        val key = when (parts[0]) {
            "DOMAIN" -> parts[1]
            "DOMAIN-SUFFIX" -> "+.${parts[1]}"
            "DOMAIN-WILDCARD" -> return@forEach
            else -> error("Неподдерживаемое DNS-исключение: $rule")
        }
        dnsPolicies[key] = if (parts[2] == "DIRECT") directDnsServers else publicDnsServers
    }
// В DNS используется суффикс зоны Web PubSub; wildcard внутри метки остаётся в маршрутах.
dnsPolicies["+.webpubsub.azure.com"] = publicDnsServers
// Все наборы имеют одинаковый приоритет сопоставления; Stash выбирает первый совпавший.
// Национальные суффиксы не превращаем в wildcard: он был бы сильнее явных proxy-наборов.
stashRules.filter { it.startsWith("RULE-SET,") }.forEach { rule ->
    val (_, name, policy) = rule.split(',')
    if (name != telegramIpProvider && checkNotNull(providers[name]).behavior == "domain") {
        dnsPolicies["rule-set:$name"] = if (policy == "DIRECT") directDnsServers else publicDnsServers
    }
}

generatedFiles[outputDirectory.resolve("dns.stoverride")] =
    buildString {
        appendLine("# Сгенерировано scripts/generate-stash.main.kts; не редактировать вручную.")
        appendLine("# Требует включённого Independent RU Routing.")
        appendLine("name: 'Independent RU DNS'")
        appendLine("desc: 'DoH через VPS, напрямую для DIRECT. Сначала обновите Independent RU Routing.'")
        appendLine("dns:")
        appendLine("  # Ранние правила Independent RU Routing задают маршрут каждого DoH по IP.")
        appendLine("  follow-rule: true")
        appendLine("  skip-cert-verify: false")
        appendLine("  # Начальное разрешение имён и поиск адреса VPS не зависят от подключения к нему.")
        listOf("default-nameserver", "proxy-server-nameserver").forEach { key ->
            appendLine("  $key: #!replace")
            directDnsServers.forEach { appendLine("    - ${yamlQuote(it)}") }
        }
        appendLine("  # Оба сервера по умолчанию идут через RU-VPS без прямого fallback.")
        appendLine("  nameserver: #!replace")
        publicDnsServers.forEach { appendLine("    - ${yamlQuote(it)}") }
        appendLine("  # Не наследуем дополнительный fallback и его географическую фильтрацию.")
        appendLine("  fallback: #!replace")
        appendLine("    []")
        appendLine("  # Для локальных имён приложению нужен реальный адрес из локальной сети.")
        appendLine("  fake-ip-filter:")
        localDomainSuffixes.forEach { suffix -> appendLine("    - '+.$suffix'") }
        appendLine("  # Словарь объединяется с частными политиками подписки, а не заменяет его целиком.")
        appendLine("  nameserver-policy:")
        localDomainSuffixes.forEach { suffix -> appendLine("    '+.$suffix': system") }
        dnsPolicies.forEach { (key, servers) ->
            appendLine("    ${yamlQuote(key)}: #!replace")
            servers.forEach { appendLine("      - ${yamlQuote(it)}") }
        }
    }

// Пишем результаты только после проверки всех входных списков и правил.
Files.createDirectories(outputDirectory.resolve("rules"))
generatedFiles.forEach { (path, content) -> Files.writeString(path, content) }
println("Stash: ${providers.size + 1} providers, ${stashRules.size} правил, ${generatedFiles.size} файлов")
println("Stash: ${providers.values.sumOf { it.payload.size }} записей в domain/ipcidr payload")
