package io.github.saginsa.jira.keycloak;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;
import java.util.Properties;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class SettingsTest {

    @Rule
    public TemporaryFolder folder = new TemporaryFolder();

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

    @Test
    public void keycloakAddressIsHttps() {
        assertNull(Settings.addressProblem("https://sso.example.com/realms/example", false));
        assertNull(Settings.addressProblem("HTTPS://sso.example.com:8443/auth/realms/example/", false));
        for (String local : new String[] {"http://localhost:8080/realms/x", "http://127.0.0.1/realms/x", "http://[::1]:8080/realms/x"}) {
            assertNull(local, Settings.addressProblem(local, false));
        }
        for (String http : new String[] {"http://sso.example.com/realms/x", "http://localhost.example.com/realms/x"}) {
            assertEquals(http, "kcsso.admin.issuer.http", Settings.addressProblem(http, false));
            assertNull(http, Settings.addressProblem(http, true));
        }
        for (String bad : new String[] {"sso.example.com/realms/x", "/realms/x", "file:///etc/passwd", "ftp://sso.example.com/x",
                "javascript:alert(1)", "https://", "https://user:pw@sso.example.com/realms/x", "https://sso.example.com/realms/x?a=b",
                "https://sso.example.com/realms/x#a", "https://sso.example.com/realms/a b"}) {
            assertEquals(bad, "kcsso.admin.issuer.bad", Settings.addressProblem(bad, true));
        }
    }

    @Test
    public void secretFromFileWinsAndIsNotSaved() throws Exception {
        File f = folder.newFile();
        Files.write(f.toPath(), "from-file\n".getBytes(StandardCharsets.UTF_8));
        Settings s = Settings.fromJson("{\"clientSecret\":\"from-database\"}");
        SecretFile.apply(s, f);
        assertEquals("from-file", s.clientSecret);
        assertFalse(s.hasSavedSecret());
        assertFalse(s.toJson().contains("from-"));
    }

    @Test
    public void missingOrEmptySecretFileDoesNotBringTheSavedSecretBack() throws Exception {
        for (File f : new File[] {new File(folder.getRoot(), "no-such-file"), folder.newFile(), folder.newFolder()}) {
            Settings s = Settings.fromJson("{\"clientSecret\":\"from-database\"}");
            SecretFile.apply(s, f);
            assertEquals("", s.clientSecret);
            assertEquals(f.getPath(), s.secretFile);
        }
    }

    @Test
    public void auditNamesTheChangesButNeverTheSecret() {
        Settings old = Settings.fromJson("{\"mode\":\"OFF\",\"clientSecret\":\"secret-1\"}");
        Settings now = Settings.fromJson("{\"mode\":\"AUTO\",\"clientSecret\":\"secret-2\",\"denyRules\":\"groups = x\"}");
        StringBuilder b = new StringBuilder();
        for (Settings.Change c : Settings.changes(old, now)) {
            b.append(c.field).append(' ').append(c.label).append(": ").append(c.from).append(" -> ").append(c.to).append('\n');
        }
        assertEquals("mode kcsso.admin.mode: OFF -> AUTO\n"
                + "clientSecret kcsso.admin.clientSecret: (set) -> (new value)\n"
                + "denyRules kcsso.admin.deny:  -> groups = x\n", b.toString());
        assertTrue("nothing changed, nothing to record", Settings.changes(now, now).isEmpty());
        assertEquals("(not set)", Settings.changes(old, new Settings()).get(0).to);
    }

    @Test
    public void everyAuditLabelHasAText() throws Exception {
        Settings other = Settings.fromJson("{\"mode\":\"AUTO\",\"issuer\":\"x\",\"clientId\":\"x\",\"clientSecret\":\"x\",\"scopes\":\"x\","
                + "\"usernameClaim\":\"x\",\"buttonText\":\"x\",\"portal\":false,\"autoOnDashboard\":false,\"autoOnSearch\":false,"
                + "\"keycloakLogout\":false,\"rememberMe\":true,\"allowRules\":\"x\",\"denyRules\":\"x\",\"noRedirectRules\":\"x\"}");
        List<Settings.Change> all = Settings.changes(new Settings(), other);
        assertEquals("every setting is recorded", 15, all.size());
        for (String lang : new String[] {"", "_ru", "_ru_RU"}) {
            Properties p = new Properties();
            try (InputStream in = SettingsTest.class.getResourceAsStream("/i18n/keycloak-sso" + lang + ".properties")) {
                p.load(in);
            }
            for (Settings.Change c : all) {
                assertNotNull(lang + " " + c.label, p.getProperty(c.label));
            }
        }
    }
}
