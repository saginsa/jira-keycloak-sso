package io.github.saginsa.jira.keycloak;

import org.junit.Before;
import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

public class PendingTest {

    private final Fakes.CookieJar browser = new Fakes.CookieJar();

    @Before
    public void jira() {
        Fakes.jira(Fakes.BASE);
    }

    private Pending start(String state, String ret) {
        return Pending.start(browser.request(), browser.response(), state, ret);
    }

    private Pending take(String state) {
        return Pending.take(browser.request(), browser.response(), state);
    }

    @Test
    public void severalTabsAreIndependentAndNeedNoSession() {
        String s1 = State.create("/browse/A-1", false);
        String s2 = State.create("/browse/A-2", false);
        Pending p1 = start(s1, "/browse/A-1");
        Pending p2 = start(s2, "/browse/A-2");
        assertNull(browser.session);
        assertNotEquals(p1.nonce, p2.nonce);
        assertNotEquals(p1.nonce, p1.verifier);
        assertEquals("RFC 7636: 43 characters or more", 43, p1.verifier.length());
        Pending back = take(s1);
        assertEquals(p1.nonce, back.nonce);
        assertEquals(p1.verifier, back.verifier);
        assertEquals("/browse/A-1", Pending.returnPath(browser.request(), s1));
        assertEquals(p2.verifier, take(s2).verifier);
        assertTrue(browser.cookies.isEmpty());
    }

    @Test
    public void cookieIsClosedAndLimitedToThePlugin() {
        start(State.create("/", false), "/");
        String h = browser.headers.get(0);
        assertTrue(h, h.matches("kcsso_go_[A-Za-z0-9_-]{16}=[A-Za-z0-9_-]{43}; Max-Age=3600; Path=/jira/plugins/servlet/keycloak"
                + "; Secure; HttpOnly; SameSite=Lax"));
    }

    @Test
    public void goodOnceAndOnlyInItsOwnBrowser() {
        String state = State.create("/", false);
        start(state, "/");
        Fakes.CookieJar other = new Fakes.CookieJar();
        assertNull(Pending.take(other.request(), other.response(), state));
        assertNotNull(take(state));
        assertNull(take(state));
    }

    @Test
    public void changedStateGivesAnotherNonceAndVerifier() {
        String state = State.create("/browse/A-1", false);
        Pending p = start(state, "/browse/A-1");
        Pending forged = take(state + "AA");
        assertNotEquals(p.nonce, forged.nonce);
        assertNotEquals(p.verifier, forged.verifier);
    }

    @Test
    public void brokenStateOrCookieIsRefused() {
        for (String s : new String[] {null, "", "made-up", "x.nLw", "a;b=c.nLw", State.create("/", false) + "\r\nX: y"}) {
            assertNull(take(s));
        }
        String state = State.create("/", false);
        start(state, "/");
        browser.cookies.entrySet().iterator().next().setValue("short");
        assertNull(take(state));
    }

    @Test
    public void sessionEndedByAnotherTabDoesNotBreakTheSignIn() {
        String state = State.create("/browse/A-1", false);
        start(state, "/browse/A-1");
        browser.session = new Fakes.Session("ended");
        browser.session.ended = true;
        assertNotNull(take(state));
        assertEquals("/browse/A-1", Pending.returnPath(browser.request(), state));
    }

    @Test
    public void nothingButPlainCharactersGetsIntoTheCookieHeader() {
        for (String[] c : new String[][] {{"a\r\nX", "1"}, {"a", "1\r\nX: y"}, {"a", "1; Domain=example.com"}, {"a=b", "1"}}) {
            assertThrows(IllegalArgumentException.class,
                    () -> Web.setCookie(browser.request(), browser.response(), c[0], c[1], 60, "/"));
        }
        assertTrue(browser.headers.isEmpty());
    }

    @Test
    public void unfinishedSignInsDoNotPileUp() {
        String last = null;
        for (int i = 0; i < 100; i++) {
            last = State.create("/", false);
            start(last, "/");
        }
        assertEquals(30, browser.cookies.size());
        assertNotNull(take(last));
    }

    @Test
    public void longReturnPathIsKeptInTheSession() {
        StringBuilder b = new StringBuilder("/issues/?jql=");
        while (b.length() < 3000) {
            b.append("text%20");
        }
        String state = State.create(b.toString(), false);
        start(state, b.toString());
        assertNotNull(take(state));
        assertEquals(b.toString(), Pending.returnPath(browser.request(), state));
        assertEquals("once", "/", Pending.returnPath(browser.request(), state));
    }
}
