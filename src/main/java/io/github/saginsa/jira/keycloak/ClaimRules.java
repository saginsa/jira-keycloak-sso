package io.github.saginsa.jira.keycloak;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * "Who may sign in" rules. One rule per line: {@code claim.path = pattern}, {@code *} matches any characters,
 * comparison ignores case. A claim that is a list matches if any element matches. Lines starting with # are comments.
 */
public final class ClaimRules {

    static final class Rule {
        final String[] path;
        final Pattern pattern;
        final String text;

        Rule(String claim, String glob, String text) {
            this.path = claim.split("\\.");
            StringBuilder re = new StringBuilder();
            String[] parts = glob.split("\\*", -1);
            for (int i = 0; i < parts.length; i++) {
                if (i > 0) {
                    re.append(".*");
                }
                re.append(Pattern.quote(parts[i]));
            }
            String r = re.toString();
            this.pattern = Pattern.compile(r, Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE | Pattern.DOTALL);
            this.text = text;
        }

        boolean matches(Map<String, Object> claims) {
            Object v = claims;
            for (String p : path) {
                if (!(v instanceof Map)) {
                    return false;
                }
                v = ((Map<?, ?>) v).get(p);
            }
            if (v instanceof Collection) {
                for (Object o : (Collection<?>) v) {
                    if (o != null && pattern.matcher(o.toString()).matches()) {
                        return true;
                    }
                }
                return false;
            }
            return v != null && pattern.matcher(v.toString()).matches();
        }
    }

    private final List<Rule> rules = new ArrayList<>();

    public ClaimRules(String text) {
        if (text == null) {
            return;
        }
        for (String line : text.split("\\r?\\n")) {
            String l = line.trim();
            if (l.isEmpty() || l.startsWith("#")) {
                continue;
            }
            int eq = l.indexOf('=');
            if (eq <= 0) {
                throw new IllegalArgumentException(l);
            }
            rules.add(new Rule(l.substring(0, eq).trim(), l.substring(eq + 1).trim(), l));
        }
    }

    public boolean isEmpty() {
        return rules.isEmpty();
    }

    /** @return the first matching rule text, or null */
    public String firstMatch(Map<String, Object> claims) {
        for (Rule r : rules) {
            if (r.matches(claims)) {
                return r.text;
            }
        }
        return null;
    }

    /** null when the user may sign in, otherwise a reason. */
    public static String check(Settings s, Map<String, Object> claims) {
        ClaimRules deny = new ClaimRules(s.denyRules);
        String d = deny.firstMatch(claims);
        if (d != null) {
            return "deny rule: " + d;
        }
        ClaimRules allow = new ClaimRules(s.allowRules);
        if (!allow.isEmpty() && allow.firstMatch(claims) == null) {
            return "no allow rule matched";
        }
        return null;
    }
}
