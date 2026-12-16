package io.github.saginsa.jira.keycloak;

import com.atlassian.jira.cluster.ClusterMessageConsumer;
import com.atlassian.jira.cluster.ClusterMessagingService;
import com.atlassian.jira.component.ComponentAccessor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Back-channel logout on a Data Center cluster. Keycloak calls from its own server, without the user's cookies, so the
 * load balancer gives the call to any node, while the session lives on one of them. The node that got the call passes
 * the session key on to the others through Jira's own messages between nodes (they travel through the database and
 * arrive within seconds). On a single node Jira has nobody to send them to.
 */
final class ClusterLogout implements ClusterMessageConsumer {

    private static final Logger log = LoggerFactory.getLogger(ClusterLogout.class);
    /** Jira allows up to 20 letters and digits. */
    static final String CHANNEL = "kcssoLogout";
    /** Jira's limit for one message. */
    private static final int MAX_MESSAGE = 200;
    /** Jira keeps listeners by weak references, this one keeps ours alive. */
    static final ClusterLogout LISTENER = new ClusterLogout();
    private static boolean listening;

    private ClusterLogout() {
    }

    /** Called with every sign-in: a node without sessions has nothing to listen for. Never fails the sign-in. */
    static synchronized void listen() {
        if (listening) {
            return;
        }
        try {
            service().registerListener(CHANNEL, LISTENER);
            listening = true;
        } catch (RuntimeException e) {
            log.warn("Cannot listen for Keycloak logouts from other cluster nodes: {}", Web.logSafe(e));
        }
    }

    /** Tells the other nodes to end the sessions with this key, see {@link Sessions#key}. */
    static void tellOthers(String key) {
        if (key.length() > MAX_MESSAGE) {
            log.warn("Keycloak back-channel logout: the session id is too long to pass on to other cluster nodes");
            return;
        }
        try {
            service().sendRemote(CHANNEL, key);
        } catch (RuntimeException e) {
            log.warn("Keycloak back-channel logout: cannot tell other cluster nodes: {}", Web.logSafe(e));
        }
    }

    @Override
    public void receive(String channel, String message, String senderId) {
        if (!CHANNEL.equals(channel) || message == null) {
            return;
        }
        int n = Sessions.logout(message);
        if (n > 0) {
            log.info("Keycloak back-channel logout from node {}: {} Jira session(s) ended", Web.logSafe(senderId), n);
        }
    }

    private static ClusterMessagingService service() {
        ClusterMessagingService s = ComponentAccessor.getComponent(ClusterMessagingService.class);
        if (s == null) {
            throw new IllegalStateException("no ClusterMessagingService");
        }
        return s;
    }
}
