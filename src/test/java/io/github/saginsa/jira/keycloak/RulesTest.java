package io.github.saginsa.jira.keycloak;

import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/** "Who may sign in" and "Requests not to send to Keycloak". */
public class RulesTest {

    private static Map<String, Object> claims() {
        Map<String, Object> c = new HashMap<>();
        c.put("email", "Anna@Example.com");
        c.put("groups", Arrays.asList("staff", null, "jira-users"));
        c.put("realm_access", Collections.singletonMap("roles", Arrays.asList("jira")));
        c.put("email_verified", true);
        return c;
    }

    private static String check(String allow, String deny) {
        Settings s = new Settings();
        s.allowRules = allow;
        s.denyRules = deny;
        return ClaimRules.check(s, claims());
    }

    @Test
    public void claimsThatMatch() {
        for (String r : new String[] {"email = *@example.com", "groups = jira-users", "groups=JIRA-*", "realm_access.roles = jira",
            "email_verified = true", "# comment\r\n\r\n  email = anna@*  "}) {
            assertNotNull(r, new ClaimRules(r).firstMatch(claims()));
        }
    }

    @Test
    public void claimsThatDoNotMatch() {
        for (String r : new String[] {"email = *@example.co", "email = .*", "email = anna", "groups = jira", "nobody = *",
            "email.domain = *", "realm_access.roles.x = *", "realm_access.other = *"}) {
            assertNull(r, new ClaimRules(r).firstMatch(claims()));
        }
    }

    @Test
    public void denyWinsOverAllow() {
        assertNull(check("", ""));
        assertNull(check("groups = staff", ""));
        assertNull(check("groups = nobody\ngroups = staff", "groups = blocked"));
        assertEquals("no allow rule matched", check("groups = nobody", ""));
        assertEquals("deny rule: groups = staff", check("groups = staff", "groups = staff"));
    }

    @Test
    public void brokenClaimRuleIsRefused() {
        for (String r : new String[] {"email", "= x"}) {
            try {
                new ClaimRules(r);
                fail(r);
            } catch (IllegalArgumentException e) {
                assertEquals(r, e.getMessage());
            }
        }
        assertTrue(new ClaimRules(null).isEmpty());
    }

    @Test
    public void headersThatMatch() {
        Settings s = new Settings();
        assertEquals("User-Agent: Mattermost-Bot",
                HeaderRules.match(s, Fakes.request("", "/", "user-agent", "mattermost-bot/1.1")));
        assertNotNull(HeaderRules.match(s, Fakes.request("", "/", "User-Agent", "Mozilla/4.0 (compatible; ms-office; MSOffice 16)")));
        assertNull(HeaderRules.match(s, Fakes.request("", "/", "User-Agent", "Mozilla/5.0 Chrome/131.0.0.0")));
        assertNull(HeaderRules.match(s, Fakes.request("", "/")));
        s.noRedirectRules = "";
        assertNull(HeaderRules.match(s, Fakes.request("", "/", "User-Agent", "Mattermost-Bot")));
    }

    @Test
    public void headerRuleThatMatchesBrowsersIsFound() {
        assertNull(new HeaderRules(HeaderRules.DEFAULT).matchesBrowser());
        for (String r : new String[] {"User-Agent: mozilla", "Accept: text/html", "Sec-Fetch-Mode: navigate", "User-Agent: YaBrowser"}) {
            assertEquals(r, new HeaderRules(HeaderRules.DEFAULT + "\n" + r).matchesBrowser());
        }
    }

    @Test
    public void brokenHeaderRuleIsRefusedAndNeverMatches() {
        for (String r : new String[] {"User-Agent", ": x", "User-Agent:", "User Agent: x"}) {
            try {
                new HeaderRules(r);
                fail(r);
            } catch (IllegalArgumentException e) {
                assertEquals(r, e.getMessage());
            }
            Settings s = new Settings();
            s.noRedirectRules = r;
            assertNull(HeaderRules.match(s, Fakes.request("", "/", "User-Agent", "x")));
        }
    }
}
