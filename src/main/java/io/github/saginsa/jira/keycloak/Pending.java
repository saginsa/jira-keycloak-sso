package io.github.saginsa.jira.keycloak;

import javax.servlet.http.HttpSession;
import java.io.Serializable;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;

/** A sign-in that went to Keycloak and has not come back yet. Kept in the HTTP session, several tabs allowed. */
public final class Pending implements Serializable {

    private static final long serialVersionUID = 1L;
    private static final String ATTR = "io.github.saginsa.kcsso.pending";
    private static final int MAX = 10;
    private static final long TTL_MS = 15 * 60_000L;

    public final String nonce;
    public final String verifier;
    public final String returnPath;
    public final long created = System.currentTimeMillis();

    public Pending(String nonce, String verifier, String returnPath) {
        this.nonce = nonce;
        this.verifier = verifier;
        this.returnPath = returnPath;
    }

    /*
     * The session keeps only JDK types (String -> String[]): a plugin class stored there survives a plugin update
     * in the user's session, and the new version fails to cast it (ClassCastException, the old class loader).
     */
    private static LinkedHashMap<String, String[]> read(HttpSession s) {
        LinkedHashMap<String, String[]> m = new LinkedHashMap<>();
        Object a = s.getAttribute(ATTR);
        if (a instanceof Map) {
            for (Map.Entry<?, ?> e : ((Map<?, ?>) a).entrySet()) {
                if (e.getKey() instanceof String && e.getValue() instanceof String[] && ((String[]) e.getValue()).length == 4) {
                    m.put((String) e.getKey(), (String[]) e.getValue());
                }
            }
        }
        return m;
    }

    private static long created(String[] v) {
        try {
            return Long.parseLong(v[3]);
        } catch (NumberFormatException e) {
            return 0L;
        }
    }

    public static synchronized void put(HttpSession s, String state, Pending p) {
        LinkedHashMap<String, String[]> m = read(s);
        long now = System.currentTimeMillis();
        for (Iterator<Map.Entry<String, String[]>> it = m.entrySet().iterator(); it.hasNext(); ) {
            if (now - created(it.next().getValue()) > TTL_MS) {
                it.remove();
            }
        }
        while (m.size() >= MAX) {
            m.remove(m.keySet().iterator().next());
        }
        m.put(state, new String[] {p.nonce, p.verifier, p.returnPath, Long.toString(p.created)});
        s.setAttribute(ATTR, m);
    }

    public static synchronized Pending take(HttpSession s, String state) {
        if (s == null || state == null) {
            return null;
        }
        LinkedHashMap<String, String[]> m = read(s);
        String[] v = m.remove(state);
        s.setAttribute(ATTR, m);
        if (v == null || System.currentTimeMillis() - created(v) > TTL_MS) {
            return null;
        }
        return new Pending(v[0], v[1], v[2]);
    }
}
