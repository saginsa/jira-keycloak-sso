package io.github.saginsa.jira.keycloak;

import com.atlassian.annotations.security.UnrestrictedAccess;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.servlet.Filter;
import javax.servlet.FilterChain;
import javax.servlet.FilterConfig;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;

/**
 * Issue search (/issues/?jql=...) in AUTO mode. Jira opens it to anonymous visitors and shows "no issues found" instead
 * of asking to sign in, so a link to a search from a mail looks broken. Send such a visitor to Keycloak and back.
 * Runs after Jira's own authentication (unlike {@link LoginPageFilter}): a "remember me" cookie, Basic auth or a
 * personal access token has already made the request a signed-in one.
 */
@UnrestrictedAccess
public class OpenPageFilter implements Filter {

    private static final Logger log = LoggerFactory.getLogger(OpenPageFilter.class);

    @Override
    public void init(FilterConfig filterConfig) {
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        HttpServletRequest req = (HttpServletRequest) request;
        HttpServletResponse resp = (HttpServletResponse) response;
        String ret = returnPath(req);
        if (ret == null) {
            chain.doFilter(request, response);
            return;
        }
        Web.noCache(resp);
        resp.sendRedirect(req.getContextPath() + Paths.LOGIN + "?return=" + Oidc.enc(ret));
    }

    /** Where to come back to after the sign-in, or null when the request goes on as usual. */
    private static String returnPath(HttpServletRequest req) {
        String path = Paths.pathOf(req);
        if (!"GET".equals(req.getMethod()) || !Paths.isIssueSearch(path) || JiraLogin.isLoggedIn(req)
                || "XMLHttpRequest".equalsIgnoreCase(req.getHeader("X-Requested-With"))) {
            return null;
        }
        Settings s = SettingsStore.effective();
        // After a refused sign-in (SKIP) or with the standard form chosen (DIRECT) the page stays as Jira shows it.
        // The SKIP cookie is left alone: it is for the login form.
        if (s.mode != Mode.AUTO || !s.autoOnSearch || Web.hasCookie(req, Web.COOKIE_DIRECT) || Web.hasCookie(req, Web.COOKIE_SKIP)) {
            return null;
        }
        String rule = HeaderRules.match(s, req);
        if (rule != null) {
            log.debug("Not sent to Keycloak, rule \"{}\": {}", Web.logSafe(rule), Web.logSafe(path));
            return null;
        }
        String full = req.getQueryString() == null ? path : path + "?" + req.getQueryString();
        // A search we could not bring the visitor back to (too long an address) is better left open than lost.
        if (!full.equals(Paths.safe(full)) || !Oidc.reachable(s.issuerNormalized())) {
            return null;
        }
        return full;
    }

    @Override
    public void destroy() {
    }
}
