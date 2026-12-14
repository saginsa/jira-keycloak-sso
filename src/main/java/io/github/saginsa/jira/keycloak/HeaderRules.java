package io.github.saginsa.jira.keycloak;

import javax.servlet.http.HttpServletRequest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * "Requests not to send to Keycloak": link preview bots, Office applications checking a link before they hand it to the
 * browser. One rule per line: {@code Header: text}, the request matches if that header contains the text (case is
 * ignored). Lines starting with # are comments. A matching request gets what Jira gives without the plugin.
 * Such a rule grants nothing: the header is the client's word, so it only chooses the login page, never access.
 */
public final class HeaderRules {

    /** Filled in for new installs and for installs updated from 1.0.4 and earlier; the administrator may clear it. */
    public static final String DEFAULT = "User-Agent: Mattermost-Bot\nUser-Agent: ms-office";

    private static final Pattern NAME = Pattern.compile("[A-Za-z0-9!#$%&'*+.^_`|~-]+");

    static final class Rule {
        final String header;
        final String text;
        final String line;

        Rule(String header, String text, String line) {
            this.header = header;
            this.text = text.toLowerCase(Locale.ROOT);
            this.line = line;
        }

        boolean matches(Map<String, List<String>> headers) {
            List<String> values = headers.get(header.toLowerCase(Locale.ROOT));
            if (values == null) {
                return false;
            }
            for (String v : values) {
                if (v != null && v.toLowerCase(Locale.ROOT).contains(text)) {
                    return true;
                }
            }
            return false;
        }
    }

    /** Requests of ordinary browsers: a rule that matches any of them would switch sign-in through Keycloak off for people. */
    private static final List<Map<String, List<String>>> BROWSERS = new ArrayList<>();

    static {
        String[] agents = {
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 YaBrowser/24.12.0.0 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1",
            "Mozilla/5.0 (Linux; Android 14; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
        };
        for (String ua : agents) {
            Map<String, List<String>> h = new LinkedHashMap<>();
            h.put("user-agent", Collections.singletonList(ua));
            h.put("accept", Collections.singletonList(
                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"));
            h.put("accept-language", Collections.singletonList("ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7"));
            h.put("accept-encoding", Collections.singletonList("gzip, deflate, br, zstd"));
            h.put("connection", Collections.singletonList("keep-alive"));
            h.put("upgrade-insecure-requests", Collections.singletonList("1"));
            h.put("sec-fetch-dest", Collections.singletonList("document"));
            h.put("sec-fetch-mode", Collections.singletonList("navigate"));
            h.put("sec-fetch-site", Collections.singletonList("none"));
            h.put("sec-fetch-user", Collections.singletonList("?1"));
            BROWSERS.add(h);
        }
    }

    private final List<Rule> rules = new ArrayList<>();

    /** @throws IllegalArgumentException with the offending line, see {@link #problem} */
    public HeaderRules(String text) {
        if (text == null) {
            return;
        }
        for (String raw : text.split("\\r?\\n")) {
            String l = raw.trim();
            if (l.isEmpty() || l.startsWith("#")) {
                continue;
            }
            int c = l.indexOf(':');
            String name = c <= 0 ? "" : l.substring(0, c).trim();
            String value = c <= 0 ? "" : l.substring(c + 1).trim();
            if (!NAME.matcher(name).matches() || value.isEmpty()) {
                throw new IllegalArgumentException(l);
            }
            rules.add(new Rule(name, value, l));
        }
    }

    /** null when the rules are fine, otherwise the first rule that also matches an ordinary browser. */
    public String matchesBrowser() {
        for (Rule r : rules) {
            for (Map<String, List<String>> b : BROWSERS) {
                if (r.matches(b)) {
                    return r.line;
                }
            }
        }
        return null;
    }

    public boolean isEmpty() {
        return rules.isEmpty();
    }

    /** @return the first matching rule, or null */
    public String firstMatch(HttpServletRequest req) {
        if (rules.isEmpty()) {
            return null;
        }
        Map<String, List<String>> h = new LinkedHashMap<>();
        for (Rule r : rules) {
            String key = r.header.toLowerCase(Locale.ROOT);
            if (!h.containsKey(key)) {
                List<String> values = new ArrayList<>();
                Enumeration<String> e = req.getHeaders(r.header);
                while (e != null && e.hasMoreElements()) {
                    values.add(e.nextElement());
                }
                h.put(key, values);
            }
            if (r.matches(h)) {
                return r.line;
            }
        }
        return null;
    }

    /** The rule of the settings that matches this request, or null. Broken rules never match (the form refuses to save them). */
    public static String match(Settings s, HttpServletRequest req) {
        try {
            return new HeaderRules(s.noRedirectRules).firstMatch(req);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
