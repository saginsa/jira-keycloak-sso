package io.github.saginsa.jira.keycloak;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * A logout Jira did in the background (the JSM portal logs out with an XHR, whose answer cannot send the browser to
 * Keycloak): the ID token waits here for the login page the portal opens next, which then ends the Keycloak session.
 * The browser only holds a random key in a cookie; the token stays on this node and is used once, within 2 minutes.
 */
public final class LogoutHandoff {

    static final int TTL_SECONDS = 120;
    private static final int MAX = 5000;
    private static final SecureRandom RND = new SecureRandom();
    private static final Map<String, String[]> PENDING = new ConcurrentHashMap<>();

    private LogoutHandoff() {
    }

    /** @return the key for the cookie, or null when too many logouts wait (then the logout stays Jira-only, as before) */
    public static String put(String idToken) {
        long now = System.currentTimeMillis();
        for (Iterator<Map.Entry<String, String[]>> it = PENDING.entrySet().iterator(); it.hasNext(); ) {
            if (now - Long.parseLong(it.next().getValue()[1]) > TTL_SECONDS * 1000L) {
                it.remove();
            }
        }
        if (PENDING.size() >= MAX) {
            return null;
        }
        byte[] b = new byte[24];
        RND.nextBytes(b);
        String key = Base64.getUrlEncoder().withoutPadding().encodeToString(b);
        PENDING.put(key, new String[] {idToken, Long.toString(now)});
        return key;
    }

    /** The ID token for this key, once; null when unknown or older than 2 minutes. */
    public static String take(String key) {
        if (key == null) {
            return null;
        }
        String[] v = PENDING.remove(key);
        if (v == null || System.currentTimeMillis() - Long.parseLong(v[1]) > TTL_SECONDS * 1000L) {
            return null;
        }
        return v[0];
    }
}
