package io.github.saginsa.jira.keycloak;

import com.atlassian.jira.component.ComponentAccessor;
import com.atlassian.jira.config.util.JiraHome;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/**
 * The client secret in a file on the server instead of the Jira database, so that database dumps, replicas and test
 * copies do not carry it: {@code keycloak-sso.secret} in the Jira home (the shared home on a cluster) or the file
 * named by -Dkeycloak.sso.secret.file. The file wins over the saved secret, which the next save then removes.
 */
final class SecretFile {

    private static final Logger log = LoggerFactory.getLogger(SecretFile.class);
    static final String PROPERTY = "keycloak.sso.secret.file";
    static final String NAME = "keycloak-sso.secret";
    private static final long MAX_BYTES = 4096;
    private static volatile boolean complained;

    private SecretFile() {
    }

    /** Puts the secret from the file, if there is one, into the settings. */
    static void apply(Settings s) {
        File f = find();
        if (f != null) {
            apply(s, f);
        }
    }

    static void apply(Settings s, File f) {
        s.secretFile = f.getPath();
        s.clientSecret = "";
        String problem = null;
        try {
            if (f.length() > MAX_BYTES) {
                problem = "too large";
            } else {
                s.clientSecret = new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8).trim();
                if (s.clientSecret.isEmpty()) {
                    problem = "empty";
                }
            }
        } catch (IOException e) {
            problem = e.toString();
        }
        if (problem != null && !complained) {
            log.error("No client secret in {}: {}. Sign-in through Keycloak will fail.", f, Web.logSafe(problem));
        }
        complained = problem != null;
    }

    /** A file named by the property counts even when it is missing: a typo must not bring back an old saved secret. */
    private static File find() {
        String named = System.getProperty(PROPERTY);
        if (named != null && !named.trim().isEmpty()) {
            return new File(named.trim());
        }
        try {
            JiraHome home = ComponentAccessor.getComponent(JiraHome.class);
            File f = home == null ? null : new File(home.getHome(), NAME);
            return f != null && f.exists() ? f : null;
        } catch (RuntimeException e) {
            return null;
        }
    }
}
