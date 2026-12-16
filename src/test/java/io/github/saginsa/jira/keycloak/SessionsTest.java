package io.github.saginsa.jira.keycloak;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

/** Sessions known to the back-channel logout, and sign-ins on their way to Keycloak. */
public class SessionsTest {

    /** What the back-channel servlet does with the sid and sub of a logout token. */
    private static int logout(String sid, String sub) {
        String key = Sessions.key(sid, sub);
        return key == null ? 0 : Sessions.logout(key);
    }

    @Test
    public void logoutBySidEndsOnlyThatSession() {
        Fakes.Session a = new Fakes.Session("a");
        Fakes.Session b = new Fakes.Session("b");
        Sessions.register("sid-a", "anna", a.wrapper());
        Sessions.register("sid-b", "anna", b.wrapper());
        assertEquals(1, logout("sid-a", "anna"));
        assertTrue(a.ended);
        assertFalse(b.ended);
        assertEquals("the second call finds nothing", 0, logout("sid-a", "anna"));
        assertEquals("by user: the ended one is skipped", 1, logout(null, "anna"));
        assertTrue(b.ended);
    }

    /** Jira hands out a wrapper made for one request; 1.0.3-1.0.7 lost it with the first garbage collection. */
    @Test
    public void logoutWorksAfterGarbageCollection() {
        Fakes.Session s = new Fakes.Session("gc");
        Sessions.register("sid-gc", "gc", s.wrapper());
        java.lang.ref.WeakReference<Object> probe = new java.lang.ref.WeakReference<>(new Object());
        for (int i = 0; i < 50 && probe.get() != null; i++) {
            System.gc();
        }
        assertNull("garbage collection did not run", probe.get());
        assertEquals(1, logout("sid-gc", "gc"));
        assertTrue(s.ended);
    }

    @Test
    public void sameSessionInAnotherWrapperIsKeptOnce() {
        Fakes.Session s = new Fakes.Session("twice");
        Sessions.register("sid-twice", "twice", s.wrapper());
        Sessions.register("sid-twice", "twice", s.wrapper());
        assertEquals(1, logout("sid-twice", null));
    }

    @Test
    public void unknownOrEmptyIdsEndNothing() {
        Fakes.Session s = new Fakes.Session("none");
        Sessions.register(null, "", s.wrapper());
        assertEquals(0, logout(null, null));
        assertEquals(0, logout("", ""));
        assertEquals(0, logout("null", null));
        assertEquals(0, logout("unknown", "unknown"));
        assertFalse(s.ended);
    }

    @Test
    public void logoutFromAnotherClusterNode() {
        Fakes.Session s = new Fakes.Session("remote");
        Sessions.register("sid-remote", "remote", s.wrapper());
        ClusterLogout node = ClusterLogout.LISTENER;
        node.receive("otherChannel", Sessions.key("sid-remote", null), "node2");
        node.receive(ClusterLogout.CHANNEL, null, "node2");
        node.receive(ClusterLogout.CHANNEL, Sessions.key("unknown", null), "node2");
        assertFalse(s.ended);
        node.receive(ClusterLogout.CHANNEL, Sessions.key("sid-remote", "remote"), "node2");
        assertTrue(s.ended);
    }

    @Test
    public void signInIsTakenOnce() {
        Fakes.Session s = new Fakes.Session("pending");
        Pending.put(s.wrapper(), "state", new Pending("nonce", "verifier", "/browse/ABC-1"));
        assertNull(Pending.take(s.wrapper(), "other"));
        assertNull(Pending.take(s.wrapper(), null));
        assertNull(Pending.take(null, "state"));
        Pending p = Pending.take(s.wrapper(), "state");
        assertEquals("nonce", p.nonce);
        assertEquals("verifier", p.verifier);
        assertEquals("/browse/ABC-1", p.returnPath);
        assertNull("no second use", Pending.take(s.wrapper(), "state"));
    }

    @Test
    public void onlyTheLastSignInsAreKept() {
        Fakes.Session s = new Fakes.Session("many");
        for (int i = 0; i < 31; i++) {
            Pending.put(s.wrapper(), "s" + i, new Pending("n", "v", "/"));
        }
        assertNull(Pending.take(s.wrapper(), "s0"));
        assertNotNull(Pending.take(s.wrapper(), "s1"));
        assertNotNull(Pending.take(s.wrapper(), "s30"));
    }
}
