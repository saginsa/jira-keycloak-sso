package io.github.saginsa.jira.keycloak;

import com.atlassian.annotations.security.UnrestrictedAccess;
import com.nimbusds.jwt.JWTClaimsSet;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;

/**
 * /plugins/servlet/keycloak/backchannel-logout — OpenID Connect Back-Channel Logout 1.0.
 * Keycloak POSTs a signed logout_token when a Keycloak session ends (sign-out in another application or in the
 * account console, an administrator's "Sign out"); the Jira sessions opened with that Keycloak session end too.
 * Set this address as "Backchannel logout URL" of the Keycloak client.
 */
@UnrestrictedAccess
public class BackchannelLogoutServlet extends HttpServlet {

    private static final Logger log = LoggerFactory.getLogger(BackchannelLogoutServlet.class);

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        Web.noCache(resp);
        Settings s = SettingsStore.load();
        if (SettingsStore.emergencyDisabled() || !s.isConfigured() || s.mode == Mode.OFF) {
            resp.sendError(HttpServletResponse.SC_NOT_IMPLEMENTED);
            return;
        }
        String token = req.getParameter("logout_token");
        if (token == null || token.isEmpty()) {
            resp.sendError(HttpServletResponse.SC_BAD_REQUEST);
            return;
        }
        JWTClaimsSet cs;
        try {
            cs = Oidc.validateLogoutToken(Oidc.metadata(s.issuerNormalized()), s, token);
        } catch (Exception e) {
            log.warn("Keycloak back-channel logout refused: {}", Web.logSafe(e));
            resp.sendError(HttpServletResponse.SC_BAD_REQUEST);
            return;
        }
        String key = Sessions.key(str(cs.getClaim("sid")), cs.getSubject());
        if (key != null) {
            int n = Sessions.logout(key);
            ClusterLogout.tellOthers(key);
            log.info("Keycloak back-channel logout: {} Jira session(s) ended on this node", n);
        }
        resp.setStatus(HttpServletResponse.SC_OK);
    }

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        resp.sendError(HttpServletResponse.SC_METHOD_NOT_ALLOWED);
    }

    private static String str(Object o) {
        return o == null ? null : o.toString();
    }
}
