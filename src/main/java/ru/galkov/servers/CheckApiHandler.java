package ru.galkov.servers;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import ru.galkov.util.BlacklistLoader;
import ru.galkov.util.BlacklistSnapshot;
import ru.galkov.util.BlockDecision;
import ru.galkov.util.HostNormalizer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

public final class CheckApiHandler implements HttpHandler {
    private static final Logger logger = LoggerFactory.getLogger(CheckApiHandler.class);
    private static final int MAX_INPUT_LENGTH = 253;      // лимит для домена/IP после извлечения
    private static final int MAX_RAW_INPUT_LENGTH = 2048; // лимит сырой строки (URL бывает длиннее домена)
    private static final int MAX_RESPONSE_LENGTH = 4096;
    private static final int MAX_REQUESTS_PER_SECOND = 100;

    private final BlacklistLoader blacklistLoader;
    private final Map<String, AtomicLong> requestCounts = new ConcurrentHashMap<>();
    private final Map<String, AtomicLong> lastRequestTime = new ConcurrentHashMap<>();

    public CheckApiHandler(BlacklistLoader blacklistLoader, int port) {
        this.blacklistLoader = blacklistLoader;
    }

    @Override
    public void handle(HttpExchange exchange) throws IOException {
        String clientIp = exchange.getRemoteAddress().getAddress().getHostAddress();
        if (!checkRateLimit(clientIp)) {
            sendResponse(exchange, 429, "{\"error\":\"Rate limit exceeded\"}");
            return;
        }
        try {
            String path = exchange.getRequestURI().getPath();
            if ("/".equals(path) || "/check".equals(path)) {
                String query = exchange.getRequestURI().getQuery();
                if (query == null || query.isBlank()) {
                    sendHtmlForm(exchange);
                    return;
                }
                handleCheck(exchange, query, clientIp);
            } else {
                sendResponse(exchange, 404, "{\"error\":\"Not found\"}");
            }
        } catch (Exception e) {
            logger.error("Check API error from {}: {}", clientIp, e.getMessage(), e);
            sendResponse(exchange, 500, "{\"error\":\"Internal server error\"}");
        }
    }

    private void handleCheck(HttpExchange exchange, String query, String clientIp) throws IOException {
        Map<String, String> params = parseQuery(query);
        String ip = params.get("ip");
        String host = params.get("host");
        String check = params.get("check");

        String rawValue = ip != null ? ip : host != null ? host : check;
        if (rawValue == null || rawValue.isBlank()) {
            sendResponse(exchange, 400, "{\"error\":\"Missing value. Use ?ip=... or ?host=... or ?check=...\"}");
            return;
        }
        if (rawValue.length() > MAX_RAW_INPUT_LENGTH) {
            sendResponse(exchange, 400, "{\"error\":\"Input too long\"}");
            return;
        }

        String originalValue;
        try {
            originalValue = URLDecoder.decode(rawValue, StandardCharsets.UTF_8).trim();
        } catch (IllegalArgumentException e) {
            sendResponse(exchange, 400, "{\"error\":\"Malformed input encoding\"}");
            return;
        }

        // ✅ Приводим строку к проверяемому значению: выделяем домен из URL
        String extractedValue = extractHostFromInput(originalValue);
        if (extractedValue == null || extractedValue.length() > MAX_INPUT_LENGTH) {
            // Невалидный ввод (нет домена или домен слишком длинный) — разрешаем,
            // но показываем пользователю и исходную строку, и пустой результат проверки
            logger.debug("[CHECK-API] Request from {}: could not extract host from {}", clientIp, originalValue);
            String jsonResponse = buildJsonResponse("domain", originalValue, "", BlockDecision.allow(), new ArrayList<>());
            sendResponse(exchange, 200, jsonResponse);
            return;
        }

        logger.debug("[CHECK-API] Request from {}: value={}, extracted={}", clientIp, originalValue, extractedValue);

        BlockDecision decision;
        String checkType;
        String checkedValue; // то, что реально ушло в проверку
        List<String> checkedIps = new ArrayList<>();

        // ✅ Проверяем, является ли извлечённое значение IP-адресом (IPv6 в скобках снимаем)
        boolean isIp = HostNormalizer.isIpLiteralFast(stripBrackets(extractedValue));

        if (isIp) {
            // ✅ Проверка IP (exact + CIDR)
            checkType = "ip";
            checkedValue = stripBrackets(extractedValue);
            decision = blacklistLoader.snapshot().checkIp(checkedValue);
            logger.debug("[CHECK-API] IP check: {} -> blocked={}, source={}, reason={}",
                    checkedValue, decision.isBlocked(), decision.getSource(), decision.getReason());
        } else {
            // ✅ Проверка домена через DNS-резолв + проверка IP (как в DNS-фильтрации)
            checkType = "domain";

            // ✅ Отсекаем безточечные числовые IPv4-записи ("5656", "0x1620", "010630"):
            // InetAddress трактует их как 32-битный адрес (5656 -> 0.0.22.24) и не даёт
            // отправлять такие строки в DNS-резолв
            if (isDotlessNumericHost(extractedValue)) {
                checkedValue = extractedValue;
                decision = BlockDecision.allow();
                logger.debug("[CHECK-API] Dotless numeric host rejected (not sent to DNS): {}", extractedValue);
            } else {
                String normalized = HostNormalizer.normalizeHost(extractedValue);
                if (normalized == null) {
                    checkedValue = extractedValue;
                    decision = BlockDecision.allow();
                    logger.debug("[CHECK-API] Invalid domain format: {}", extractedValue);
                } else {
                    checkedValue = normalized;
                    decision = checkDomainWithDns(normalized, checkedIps);
                    logger.debug("[CHECK-API] Domain check: {} -> blocked={}, source={}, reason={}, rule={}, ipsChecked={}",
                            normalized, decision.isBlocked(), decision.getSource(),
                            decision.getReason(), decision.getMatchedRule(), checkedIps.size());
                }
            }
        }

        if (decision == null) decision = BlockDecision.allow();

        String jsonResponse = buildJsonResponse(checkType, originalValue, checkedValue, decision, checkedIps);
        if (jsonResponse.length() > MAX_RESPONSE_LENGTH) {
            jsonResponse = jsonResponse.substring(0, MAX_RESPONSE_LENGTH) + "\"}";
        }

        sendResponse(exchange, 200, jsonResponse);
    }

    /**
     * Приводит вводимую строку к виду, который уходит в проверку.
     * Из URL извлекается только домен: схема, путь, query, fragment, userinfo и порт отбрасываются.
     * Примеры:
     *   http://asdf.facebook.com            -> asdf.facebook.com
     *   asdf.facebook.com/sadfasdf          -> asdf.facebook.com
     *   https://www.ffff.com/?sdgfl         -> www.ffff.com
     *   https://www.ffff.com/sdgfl=5        -> www.ffff.com
     *   http://user:pass@fff.com:8080/x     -> fff.com
     *   1.2.3.0/24                          -> 1.2.3.0/24 (CIDR сохраняется)
     *   [2001:db8::1]:443                   -> [2001:db8::1]
     * Возвращает null, если домен/IP выделить не удалось.
     */
    static String extractHostFromInput(String input) {
        if (input == null) return null;
        String s = input.trim();
        if (s.isEmpty()) return null;

        // 1. Убираем схему (http://, https://, ftp:// и т.п.)
        int schemeEnd = s.indexOf("://");
        if (schemeEnd > 0) {
            s = s.substring(schemeEnd + 3);
        }

        // 2. Обрезаем всё по первому '/'. Исключение — CIDR-нотация для IP: a.b.c.d/n сохраняется целиком,
        //    чтобы не ломать проверку подсетей (isIpLiteralFast на оставшейся части вернёт true).
        int slash = s.indexOf('/');
        if (slash >= 0) {
            String before = s.substring(0, slash);
            if (HostNormalizer.isIpLiteralFast(before)) {
                return s; // это CIDR, а не URL
            }
            s = s.substring(0, slash);
        }

        // 3. Обрезаем query и fragment
        int idx = s.indexOf('?');
        if (idx >= 0) s = s.substring(0, idx);
        idx = s.indexOf('#');
        if (idx >= 0) s = s.substring(0, idx);

        // 4. Убираем userinfo (user:pass@host)
        idx = s.lastIndexOf('@');
        if (idx >= 0) s = s.substring(idx + 1);

        // 5. Убираем порт (IPv6-литералы в скобках оставляем как есть)
        if (s.startsWith("[")) {
            idx = s.indexOf(']');
            if (idx < 0) return null;
            s = s.substring(0, idx + 1);
        } else {
            int colon = s.lastIndexOf(':');
            if (colon >= 0) {
                String after = s.substring(colon + 1);
                // после ':' должны быть только цифры (порт); иначе это некорректный ввод
                if (after.isEmpty() || !isAllDigits(after)) return null;
                s = s.substring(0, colon);
            }
        }

        // 6. Нормализация: нижний регистр, снятие завершающей точки FQDN ("example.com." -> "example.com")
        s = s.toLowerCase();
        while (s.endsWith(".")) {
            s = s.substring(0, s.length() - 1);
        }
        return s.isEmpty() ? null : s;
    }

    private static boolean isAllDigits(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (!Character.isDigit(s.charAt(i))) return false;
        }
        return true;
    }

    /**
     * Распознаёт IPv4-записи без точек, которые InetAddress может интерпретировать
     * как 32-битный адрес: десятичные ("5656"), шестнадцатеричные ("0x1620"),
     * восьмеричные ("010630"), с завершающей точкой ("5656.").
     * Такие строки не отправляются в DNS-резолв.
     */
    private static boolean isDotlessNumericHost(String s) {
        if (s == null || s.isEmpty()) return false;
        String t = s;
        if (t.endsWith(".")) {
            t = t.substring(0, t.length() - 1);
        }
        if (t.isEmpty()) return false;

        // десятичная запись целиком из цифр
        boolean allDigits = true;
        for (int i = 0; i < t.length(); i++) {
            if (!Character.isDigit(t.charAt(i))) { allDigits = false; break; }
        }
        if (allDigits) {
            try {
                long v = Long.parseLong(t);
                return v >= 0 && v <= 0xFFFFFFFFL; // укладывается в 32 бита — числовой IP-адрес
            } catch (NumberFormatException e) {
                return false; // слишком длинное число — обычный (кривой) домен
            }
        }

        // шестнадцатеричная запись вида 0x..., 0X...
        String lower = t.toLowerCase();
        if (lower.startsWith("0x")) {
            return lower.length() > 2 && lower.substring(2).chars().allMatch(c ->
                    Character.isDigit(c) || (c >= 'a' && c <= 'f'));
        }
        // восьмеричная запись вида 0...
        if (lower.startsWith("0") && lower.length() > 1) {
            return lower.substring(1).chars().allMatch(c -> c >= '0' && c <= '7');
        }
        return false;
    }

    private static String stripBrackets(String s) {
        if (s == null) return null;
        String t = s.trim();
        if (t.startsWith("[") && t.endsWith("]")) {
            return t.substring(1, t.length() - 1);
        }
        return t;
    }

    /**
     * Проверка домена с DNS-резолвом и проверкой IP-адресов (как в DNS-фильтрации).
     */
    private BlockDecision checkDomainWithDns(String domain, List<String> checkedIps) {
        BlacklistSnapshot snapshot = blacklistLoader.snapshot();

        // 1. Проверяем сам домен
        BlockDecision domainDecision = snapshot.checkDomain(domain);
        if (domainDecision.isBlocked()) {
            logger.debug("[CHECK-API-DNS] Domain blocked directly: {}", domain);
            return domainDecision;
        }

        // 2. Делаем DNS-запрос (A и AAAA записи)
        try {
            InetAddress[] addresses = InetAddress.getAllByName(domain);
            if (addresses != null && addresses.length > 0) {
                for (InetAddress addr : addresses) {
                    String ip = addr.getHostAddress();
                    checkedIps.add(ip);

                    // 3. Проверяем каждый IP через blacklist (exact + CIDR)
                    BlockDecision ipDecision = snapshot.checkIp(ip);
                    if (ipDecision.isBlocked()) {
                        logger.debug("[CHECK-API-DNS] Domain {} blocked by IP: {} (source={}, reason={})",
                                domain, ip, ipDecision.getSource(), ipDecision.getReason());
                        return ipDecision;
                    }
                }
            }
        } catch (Exception e) {
            logger.warn("[CHECK-API-DNS] DNS resolution failed for {}: {}", domain, e.getMessage());
        }

        // 4. Если ни домен, ни IP не заблокированы — разрешаем
        logger.debug("[CHECK-API-DNS] Domain {} allowed (no matches in blacklist)", domain);
        return BlockDecision.allow();
    }

    private void sendHtmlForm(HttpExchange exchange) throws IOException {
        String html = "<!DOCTYPE html><html><head><meta charset=\"UTF-8\"><title>Check API</title>" +
                "<style>body{font-family:Arial,sans-serif;margin:40px}input{padding:8px;width:400px}button{padding:8px 16px}#result{margin-top:20px;padding:10px;border:1px solid #ccc;display:none}.info{color:#666;font-size:12px;margin-top:10px}</style></head>" +
                "<body><h1>Проверка запрещённых доменов, ip адресов</h1>" +
                "<form id=\"checkForm\">" +
                "<input type=\"text\" id=\"value\" name=\"check\" placeholder=\"Введите домен, URL или IP-адрес\" required>" +
                "<button type=\"submit\">Проверить</button></form>" +
                "<div id=\"result\"></div>" +
                "<div class=\"info\">На вход можно передать полный URL: схема, путь, параметры запроса, порт и данные пользователя будут отброшены — проверяется только домен. Затем домен разрешается в IP‑адреса, и проверяются и домен, и IP (по тому же алгоритму, что и при DNS‑фильтрации)</div>" +
                "<script>document.getElementById('checkForm').addEventListener('submit',async e=>{e.preventDefault();const v=document.getElementById('value').value;if(!v)return;try{const r=await fetch('/check?check='+encodeURIComponent(v));const j=await r.json();document.getElementById('result').style.display='block';let html='';if(j.blocked){html+='<strong style=\"color:red\">Домен с списке запрещённых, фильтруется.</strong><br>';}else{html+='<strong style=\"color:green\">Домен не фильтруется, разрешён.</strong><br>';}html+='<strong>Тип проверки:</strong> '+j.type+'<br><strong>Полученная строка:</strong> '+(j.input!==undefined?j.input:j.value)+'<br><strong>Проверялся домен:</strong> '+(j.value||'')+(j.checkedIps?'<br><strong>Checked IPs:</strong> '+j.checkedIps.join(', '):'');if(j.blocked){html+='<br><strong>Список проверки:</strong> '+j.source+'<br><strong>Логика проверки:</strong> '+j.reason+'<br><strong>Правило для:</strong> '+j.rule;}document.getElementById('result').innerHTML=html;}catch(e){document.getElementById('result').style.display='block';document.getElementById('result').innerHTML='<strong>Error:</strong> '+e.message;}});</script></body></html>";
        exchange.getResponseHeaders().add("Content-Type", "text/html; charset=UTF-8");
        exchange.sendResponseHeaders(200, html.getBytes(StandardCharsets.UTF_8).length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(html.getBytes(StandardCharsets.UTF_8));
        }
    }

    private boolean checkRateLimit(String clientIp) {
        long now = System.currentTimeMillis();
        AtomicLong count = requestCounts.computeIfAbsent(clientIp, k -> new AtomicLong(0));
        AtomicLong lastTime = lastRequestTime.computeIfAbsent(clientIp, k -> new AtomicLong(now));
        long last = lastTime.get();
        if (now - last > 1000) { count.set(0); lastTime.set(now); }
        return count.incrementAndGet() <= MAX_REQUESTS_PER_SECOND;
    }

    private Map<String, String> parseQuery(String query) {
        Map<String, String> params = new HashMap<>();
        for (String pair : query.split("&")) {
            int idx = pair.indexOf("=");
            if (idx > 0) {
                String key = URLDecoder.decode(pair.substring(0, idx), StandardCharsets.UTF_8);
                String value = URLDecoder.decode(pair.substring(idx + 1), StandardCharsets.UTF_8);
                params.put(key, value);
            }
        }
        return params;
    }

    private String buildJsonResponse(String type, String inputValue, String checkedValue,
                                     BlockDecision decision, List<String> checkedIps) {
        StringBuilder sb = new StringBuilder();
        sb.append("{");
        sb.append("\"blocked\":").append(decision.isBlocked());
        sb.append(",\"type\":\"").append(type).append("\"");
        sb.append(",\"input\":\"").append(escapeJson(inputValue)).append("\"");
        sb.append(",\"value\":\"").append(escapeJson(checkedValue == null ? "" : checkedValue)).append("\"");
        if (!checkedIps.isEmpty()) {
            sb.append(",\"checkedIps\":[");
            for (int i = 0; i < checkedIps.size(); i++) {
                if (i > 0) sb.append(",");
                sb.append("\"").append(escapeJson(checkedIps.get(i))).append("\"");
            }
            sb.append("]");
        }
        if (decision.isBlocked()) {
            sb.append(",\"source\":\"").append(escapeJson(decision.getSource())).append("\"");
            sb.append(",\"reason\":\"").append(escapeJson(decision.getReason().name())).append("\"");
            sb.append(",\"rule\":\"").append(escapeJson(decision.getMatchedRule())).append("\"");
            sb.append(",\"action\":\"").append(escapeJson(decision.getAction().name())).append("\"");
        }
        sb.append("}");
        return sb.toString();
    }

    private String escapeJson(String value) {
        if (value == null) return "";
        return value.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n")
                .replace("\r", "\\r").replace("\t", "\\t").replace("<", "\\u003c")
                .replace(">", "\\u003e").replace("&", "\\u0026");
    }

    private void sendResponse(HttpExchange exchange, int statusCode, String response) throws IOException {
        exchange.getResponseHeaders().add("Content-Type", "application/json; charset=UTF-8");
        exchange.getResponseHeaders().add("Access-Control-Allow-Origin", "*");
        exchange.sendResponseHeaders(statusCode, response.getBytes(StandardCharsets.UTF_8).length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(response.getBytes(StandardCharsets.UTF_8));
        }
    }
}
