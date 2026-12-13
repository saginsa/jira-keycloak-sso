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

    @SuppressWarnings("unchecked")
    public static synchronized void put(HttpSession s, String state, Pending p) {
        LinkedHashMap<String, Pending> m = (LinkedHashMap<String, Pending>) s.getAttribute(ATTR);
        m = m == null ? new LinkedHashMap<>() : new LinkedHashMap<>(m);
        long now = System.currentTimeMillis();
        for (Iterator<Map.Entry<String, Pending>> it = m.entrySet().iterator(); it.hasNext(); ) {
            if (now - it.next().getValue().created > TTL_MS) {
                it.remove();
            }
        }
        while (m.size() >= MAX) {
            m.remove(m.keySet().iterator().next());
        }
        m.put(state, p);
        s.setAttribute(ATTR, m);
    }

    @SuppressWarnings("unchecked")
    public static synchronized Pending take(HttpSession s, String state) {
        if (s == null || state == null) {
            return null;
        }
        LinkedHashMap<String, Pending> m = (LinkedHashMap<String, Pending>) s.getAttribute(ATTR);
        if (m == null) {
            return null;
        }
        m = new LinkedHashMap<>(m);
        Pending p = m.remove(state);
        s.setAttribute(ATTR, m);
        if (p != null && System.currentTimeMillis() - p.created > TTL_MS) {
            return null;
        }
        return p;
    }
}
