package io.github.saginsa.jira.keycloak;

import org.junit.Before;
import org.junit.Test;

import java.util.Collections;
import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class PathsTest {

    @Before
    public void jira() {
        Fakes.jira(Fakes.BASE + "/");
    }

    private static String login(String path, String name, String value) {
        Map<String, String> p = name == null ? Collections.emptyMap() : Collections.singletonMap(name, value);
        return Paths.returnFromLoginPage(path, p);
    }

    @Test
    public void safeKeepsPagesOfThisJira() {
        for (String p : new String[] {"/", "/browse/ABC-1", "/issues/?jql=project%20%3D%20ABC", "/browse/ABC-1#comment-5",
            "/servicedesk/customer/portal/3", "/secure/Dashboard.jspa?selectPageId=1", "/x?u=https://other.example.com/"}) {
            assertEquals(p, Paths.safe(p));
        }
    }

    @Test
    public void safeRefusesOtherSitesAndBrokenAddresses() {
        StringBuilder tooLong = new StringBuilder("/");
        for (int i = 0; i < 4000; i++) {
            tooLong.append('a');
        }
        for (String p : new String[] {null, "", "browse/ABC-1", "//evil.example.com", "///evil.example.com", "/\\evil.example.com",
            "/a\\b", "https://evil.example.com/", "javascript:alert(1)", "/javascript:alert(1)", "/https://evil.example.com",
            "/a\r\nSet-Cookie: x=1", "/a\tb", "/a\u007f", "/\u0000", tooLong.toString()}) {
            assertEquals("/", Paths.safe(p));
        }
    }

    @Test
    public void safeRefusesPagesThatAreNoPlaceToLand() {
        for (String p : new String[] {"/rest/api/2/myself", "/plugins/servlet", "/plugins/servlet?state=x", Paths.LOGIN,
            Paths.CALLBACK + "?code=1", "/login.jsp", "/login.jsp?os_destination=%2F", "/servicedesk/customer/user/login",
            "/servicedesk/customer/portal/3/user/login"}) {
            assertEquals("/", Paths.safe(p));
        }
    }

    @Test
    public void returnFromJiraLoginPage() {
        assertEquals("/browse/ABC-1", login("/login.jsp", "os_destination", "/browse/ABC-1"));
        assertEquals("/browse/ABC-1", login("/login.jsp", "os_destination", "browse/ABC-1"));
        assertEquals("/", login("/login.jsp", null, null));
        assertEquals("/", login("/secure/Dashboard.jspa", null, null));
        assertEquals("/browse/ABC-1", login("/browse/ABC-1", null, null));
    }

    @Test
    public void returnFromFullAddress() {
        assertEquals("/browse/ABC-1", login("/login.jsp", "os_destination", Fakes.BASE + "/browse/ABC-1"));
        assertEquals("/browse/ABC-1", login("/login.jsp", "os_destination", "HTTPS://JIRA.example.com/jira/browse/ABC-1"));
        assertEquals("/?a=1", login("/login.jsp", "os_destination", Fakes.BASE + "?a=1"));
        assertEquals("/", login("/login.jsp", "os_destination", Fakes.BASE));
        assertEquals("/", login("/login.jsp", "os_destination", Fakes.BASE + ".evil.example.com/"));
        assertEquals("/", login("/login.jsp", "os_destination", Fakes.BASE + "@evil.example.com/"));
        assertEquals("/", login("/login.jsp", "os_destination", Fakes.BASE + "//evil.example.com/"));
        assertEquals("/", login("/login.jsp", "os_destination", "https://evil.example.com/"));
    }

    @Test
    public void unknownBaseUrlTrustsNoFullAddress() {
        Fakes.jira(null);
        assertEquals("", Paths.baseUrl());
        assertEquals("/", login("/login.jsp", "os_destination", "https://evil.example.com/"));
    }

    @Test
    public void returnFromPortalLoginPage() {
        assertEquals("/servicedesk/customer/portals", login("/servicedesk/customer/user/login", null, null));
        assertEquals("/servicedesk/customer/portal/3", login("/servicedesk/customer/portal/3/user/login", null, null));
        assertEquals("/servicedesk/customer/portal/3/ABC-1",
                login("/servicedesk/customer/user/login", "destination", "portal/3/ABC-1"));
        assertEquals("/", login("/servicedesk/customer/user/login", "destination", "//evil.example.com"));
    }

    @Test
    public void returnFromPageString() {
        assertEquals("/browse/ABC-1", Paths.returnFromPageString("/login.jsp?os_destination=%2Fbrowse%2FABC-1#top"));
        assertEquals("/", Paths.returnFromPageString(null));
        assertEquals("/", Paths.returnFromPageString(""));
        assertEquals("/", Paths.returnFromPageString("//evil.example.com?os_destination="));
        assertEquals("/", Paths.returnFromPageString("/login.jsp?os_destination=%2F%2Fevil.example.com"));
    }

    @Test
    public void parseQuery() {
        Map<String, String> m = Paths.parseQuery("a=1&a=2&b=%D1%8F+x&c&bad=%zz&&=e");
        assertEquals("the first value wins", "1", m.get("a"));
        assertEquals("я x", m.get("b"));
        assertEquals("", m.get("c"));
        assertFalse(m.containsKey("bad"));
        assertTrue(Paths.parseQuery(null).isEmpty());
    }

    @Test
    public void pathOfRequest() {
        assertEquals("/browse/ABC-1", Paths.pathOf(Fakes.request("/jira", "/jira/browse/ABC-1")));
        assertEquals("/", Paths.pathOf(Fakes.request("/jira", "/jira")));
        assertEquals("/issues/", Paths.pathOf(Fakes.request("", "/issues/")));
    }

    @Test
    public void issueSearchAndPortalLogin() {
        assertTrue(Paths.isIssueSearch("/issues/"));
        assertTrue(Paths.isIssueSearch("/issues"));
        assertFalse(Paths.isIssueSearch("/issues/x"));
        assertTrue(Paths.isPortalLogin("/servicedesk/customer/portal/3/user/login"));
        assertFalse(Paths.isPortalLogin("/servicedesk/customer/portal/3/user/login/x"));
    }

    @Test
    public void loginFormAddresses() {
        assertEquals("/jira/login.jsp?direct=1", Paths.directLogin("/jira", "/"));
        assertEquals("/login.jsp?direct=1&os_destination=%2Fbrowse%2FABC-1", Paths.directLogin("", "/browse/ABC-1"));
        assertEquals("/servicedesk/customer/user/login?direct=1&destination=portal%2F3",
                Paths.directLogin("", "/servicedesk/customer/portal/3"));
        assertEquals("/login.jsp", Paths.formLogin("", null));
        assertEquals("/login.jsp?os_destination=%2Fbrowse%2FABC-1", Paths.formLogin("", "/browse/ABC-1"));
    }

    @Test
    public void locationIsAscii() {
        assertEquals("/jira/secure/attachment/1/%D0%AF%201.pdf", Paths.location("/jira", "/secure/attachment/1/Я 1.pdf"));
        assertEquals("/issues/?jql=a%20~%20%22b%22", Paths.location("", "/issues/?jql=a ~ \"b\""));
        assertEquals("/%F0%9F%98%80", Paths.location("", "/\uD83D\uDE00"));
        assertEquals("a broken escape", "/100%25/5%25", Paths.location("", "/100%/5%"));
        for (String p : new String[] {"/", "/browse/ABC-1?a=1&b=2#c", "/issues/?jql=a%20%D1%8F+b", "/x?a[]=1"}) {
            assertEquals(p, Paths.location("", p));
        }
    }

    @Test
    public void stateCarriesTheReturnPath() {
        String state = State.create("/issues/?jql=text ~ \"я\"", false);
        assertEquals("/issues/?jql=text ~ \"я\"", State.returnPath(state));
        assertFalse(State.isRetry(state));
        assertTrue(State.isRetry(State.create("/", true)));
    }

    @Test
    public void stateFromOutsideIsNotTrusted() {
        assertEquals("/", State.returnPath(State.create("//evil.example.com", false)));
        for (String s : new String[] {null, "", "abc", "abc.", "abc.n", "abc.n***"}) {
            assertEquals("/", State.returnPath(s));
            assertFalse(State.isRetry(s));
        }
    }
}
