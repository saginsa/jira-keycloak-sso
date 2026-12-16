package io.github.saginsa.jira.keycloak;

import javax.servlet.http.HttpSession;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Jira sessions opened through Keycloak, by Keycloak session id (sid) and by subject (sub), so that a back-channel
 * logout from Keycloak can end them. In memory of the node that holds the session; on a Data Center cluster a logout
 * reaches it through {@link ClusterLogout}. Sessions opened before a plugin update are not known.
 * The references are strong on purpose: Jira gives a plugin a wrapper made for one request, nothing else holds it, and
 * a weak reference to it is gone with the next garbage collection while the session itself lives on.
 * Ended sessions are dropped every few minutes.
 */
final class Sessions {

    private static final Map<String, List<HttpSession>> BY_KEY = new ConcurrentHashMap<>();
    private static final long PRUNE_EVERY_MS = 5 * 60_000L;
    private static long pruned = System.currentTimeMillis();

    private Sessions() {
    }

    static void register(String sid, String sub, HttpSession session) {
        ClusterLogout.listen();
        add("sid:" + sid, session);
        add("sub:" + sub, session);
        long now = System.currentTimeMillis();
        synchronized (Sessions.class) {
            if (now - pruned < PRUNE_EVERY_MS) {
                return;
            }
            pruned = now;
        }
        for (String key : BY_KEY.keySet()) {
            BY_KEY.computeIfPresent(key, (k, list) -> {
                List<HttpSession> l = alive(list);
                return l.isEmpty() ? null : l;
            });
        }
    }

    private static void add(String key, HttpSession session) {
        if (key.endsWith(":null") || key.endsWith(":")) {
            return;
        }
        BY_KEY.compute(key, (k, list) -> {
            List<HttpSession> l = list == null ? new ArrayList<>() : alive(list);
            l.removeIf(s -> s.getId().equals(session.getId())); // the same session in another wrapper
            l.add(session);
            return l;
        });
    }

    /** What a logout ends: this Keycloak session (sid) or, without sid, all of this user (sub); null without both. */
    static String key(String sid, String sub) {
        if (sid != null && !sid.isEmpty()) {
            return "sid:" + sid;
        }
        return sub != null && !sub.isEmpty() ? "sub:" + sub : null;
    }

    /** Ends the Jira sessions with this key on this node. Returns how many. */
    static int logout(String key) {
        List<HttpSession> l = BY_KEY.remove(key);
        int n = 0;
        if (l != null) {
            for (HttpSession s : l) {
                try {
                    s.invalidate();
                    n++;
                } catch (IllegalStateException alreadyGone) {
                    // the user logged out or the session expired in the meantime
                }
            }
        }
        return n;
    }

    /** A new list without the sessions that have ended (logout, timeout). */
    private static List<HttpSession> alive(List<HttpSession> list) {
        List<HttpSession> l = new ArrayList<>(list.size() + 1);
        for (HttpSession s : list) {
            try {
                s.getCreationTime(); // throws when the session has ended
                l.add(s);
            } catch (IllegalStateException ended) {
                // dropped
            }
        }
        return l;
    }
}
