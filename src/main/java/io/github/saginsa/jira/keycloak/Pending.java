package io.github.saginsa.jira.keycloak;

import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * A sign-in that went to Keycloak and has not come back yet.
 *
 * Each sign-in has a cookie of its own. It used to be kept in the HTTP session, but a browser without a session that
 * opens many tabs at once gets a new session from every answer and keeps only the last one: the other tabs lost
 * their sign-in. The cookie holds a random secret; the nonce and the PKCE verifier are derived from it and from the
 * state, so a callback is good only in the browser that started the sign-in and only with an unchanged state.
 */
public final class Pending {

    static final String COOKIE_PREFIX = "kcsso_go_";
    private static final int TTL_SECONDS = 60 * 60;
    /** Abandoned sign-ins are dropped above this number, so that the cookies never outgrow the request header. */
    private static final int MAX_COOKIES = 30;
    private static final Pattern STATE = Pattern.compile("^[A-Za-z0-9_-]{32}\\.[rn][A-Za-z0-9_-]*$");
    private static final Pattern COOKIE_NAME = Pattern.compile("^" + COOKIE_PREFIX + "[A-Za-z0-9_-]{16}$");
    private static final Pattern SECRET = Pattern.compile("^[A-Za-z0-9_-]{43}$");

    /** Return paths too long for the state, state -> {path, time}. Only JDK types: the session outlives a plugin update. */
    private static final String LONG_RETURN_ATTR = "io.github.saginsa.kcsso.longReturn";
    private static final int MAX_LONG_RETURN = 30;

    public final String nonce;
    public final String verifier;

    private Pending(String secret, String state) {
        this.nonce = derive("nonce", secret, state);
        this.verifier = derive("verifier", secret, state);
    }

    /** Remembers a new sign-in in the browser. */
    public static Pending start(HttpServletRequest req, HttpServletResponse resp, String state, String returnPath) {
        List<String> old = cookies(req);
        // browsers send older cookies first
        for (int i = 0; i <= old.size() - MAX_COOKIES; i++) {
            Web.setCookie(req, resp, old.get(i), "", 0, Paths.SERVLET);
        }
        String secret = Oidc.random(32);
        Web.setCookie(req, resp, cookieName(state), secret, TTL_SECONDS, Paths.SERVLET);
        if (!State.carries(returnPath)) {
            putLongReturn(req.getSession(true), state, returnPath);
        }
        return new Pending(secret, state);
    }

    /** The sign-in this state belongs to, once; null when this browser did not start it or it has expired. */
    public static Pending take(HttpServletRequest req, HttpServletResponse resp, String state) {
        if (state == null || !STATE.matcher(state).matches()) {
            return null;
        }
        String name = cookieName(state);
        String secret = Web.cookieValue(req, name);
        if (secret == null) {
            return null;
        }
        Web.setCookie(req, resp, name, "", 0, Paths.SERVLET);
        return SECRET.matcher(secret).matches() ? new Pending(secret, state) : null;
    }

    /** Where this sign-in was going: from the state or, for a long address, from the session. */
    public static String returnPath(HttpServletRequest req, String state) {
        HttpSession s = req.getSession(false);
        String kept = null;
        try {
            kept = s == null || state == null ? null : takeLongReturn(s, state);
        } catch (IllegalStateException ended) {
            // another tab has just signed in and ended the session this request came with
        }
        return kept == null ? State.returnPath(state) : Paths.safe(kept);
    }

    private static String cookieName(String state) {
        return COOKIE_PREFIX + state.substring(0, 16);
    }

    private static List<String> cookies(HttpServletRequest req) {
        List<String> names = new ArrayList<>();
        Cookie[] cs = req.getCookies();
        if (cs != null) {
            for (Cookie c : cs) {
                if (COOKIE_NAME.matcher(c.getName()).matches()) {
                    names.add(c.getName());
                }
            }
        }
        return names;
    }

    private static String derive(String what, String secret, String state) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256")
                    .digest((what + "\n" + secret + "\n" + state).getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(d);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static LinkedHashMap<String, String[]> longReturns(HttpSession s) {
        LinkedHashMap<String, String[]> m = new LinkedHashMap<>();
        Object a = s.getAttribute(LONG_RETURN_ATTR);
        if (a instanceof Map) {
            for (Map.Entry<?, ?> e : ((Map<?, ?>) a).entrySet()) {
                m.put((String) e.getKey(), (String[]) e.getValue());
            }
        }
        return m;
    }

    private static synchronized void putLongReturn(HttpSession s, String state, String path) {
        LinkedHashMap<String, String[]> m = longReturns(s);
        long now = System.currentTimeMillis();
        for (Iterator<String[]> it = m.values().iterator(); it.hasNext(); ) {
            if (now - Long.parseLong(it.next()[1]) > TTL_SECONDS * 1000L) {
                it.remove();
            }
        }
        while (m.size() >= MAX_LONG_RETURN) {
            m.remove(m.keySet().iterator().next());
        }
        m.put(state, new String[] {path, Long.toString(now)});
        s.setAttribute(LONG_RETURN_ATTR, m);
    }

    private static synchronized String takeLongReturn(HttpSession s, String state) {
        LinkedHashMap<String, String[]> m = longReturns(s);
        String[] v = m.remove(state);
        if (v == null) {
            return null;
        }
        s.setAttribute(LONG_RETURN_ATTR, m);
        return v[0];
    }
}
