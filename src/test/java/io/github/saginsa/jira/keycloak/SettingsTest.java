package io.github.saginsa.jira.keycloak;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class SettingsTest {

    @Test
    public void savedSettingsComeBack() {
        Settings s = new Settings();
        s.mode = Mode.AUTO;
        s.issuer = "https://sso.example.com/realms/example";
        s.clientId = "jira";
        s.clientSecret = "s\"e\\cret";
        s.buttonText = "Войти";
        s.portal = false;
        s.autoOnSearch = false;
        s.rememberMe = true;
        s.allowRules = "groups = a\ngroups = b";
        s.noRedirectRules = "";
        Settings r = Settings.fromJson(s.toJson());
        assertEquals(s.toJson(), r.toJson());
        assertEquals(Mode.AUTO, r.mode);
        assertEquals("s\"e\\cret", r.clientSecret);
        assertEquals("an emptied field stays empty", "", r.noRedirectRules);
        assertFalse(r.autoOnSearch);
        assertTrue(r.isConfigured());
    }

    @Test
    public void nothingSavedOrBrokenMeansOff() {
        for (String json : new String[] {null, "", "  ", "{", "[]", "{\"mode\":\"whatever\"}"}) {
            Settings s = Settings.fromJson(json);
            assertEquals(Mode.OFF, s.mode);
            assertFalse(s.isConfigured());
        }
    }

    @Test
    public void searchFollowsTheDashboardAfterAnUpdateFrom106() {
        assertFalse(Settings.fromJson("{\"autoOnDashboard\":false}").autoOnSearch);
        assertTrue(Settings.fromJson("{\"autoOnDashboard\":true}").autoOnSearch);
        assertTrue(Settings.fromJson("{\"autoOnDashboard\":false,\"autoOnSearch\":true}").autoOnSearch);
    }

    @Test
    public void settingsOf104GetTheDefaultHeaderRules() {
        assertEquals(HeaderRules.DEFAULT, Settings.fromJson("{\"mode\":\"AUTO\"}").noRedirectRules);
    }

    @Test
    public void issuerWithoutTrailingSlashes() {
        Settings s = new Settings();
        s.issuer = " https://sso.example.com/realms/example// ";
        assertEquals("https://sso.example.com/realms/example", s.issuerNormalized());
    }
}
