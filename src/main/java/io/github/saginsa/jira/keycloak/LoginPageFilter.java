package io.github.saginsa.jira.keycloak;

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
 * On the login pages (Jira and the JSM portal) in AUTO mode: send the visitor straight to Keycloak.
 * {@code ?direct=1} opens the standard form and keeps it for 15 minutes; after a failed sign-in the form is shown once.
 */
public class LoginPageFilter implements Filter {

    private static final Logger log = LoggerFactory.getLogger(LoginPageFilter.class);

    @Override
    public void init(FilterConfig filterConfig) {
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        HttpServletRequest req = (HttpServletRequest) request;
        HttpServletResponse resp = (HttpServletResponse) response;
        if (!"GET".equals(req.getMethod())) {
            chain.doFilter(request, response);
            return;
        }
        Settings s = SettingsStore.effective();
        if (s.mode == Mode.OFF) {
            chain.doFilter(request, response);
            return;
        }
        String path = Paths.pathOf(req);
        boolean portal = Paths.isPortalLogin(path);
        if (portal && !s.portal) {
            chain.doFilter(request, response);
            return;
        }
        if ("1".equals(req.getParameter("direct"))) {
            Web.setCookie(req, resp, Web.COOKIE_DIRECT, 900);
            chain.doFilter(request, response);
            return;
        }
        if (Web.hasCookie(req, Web.COOKIE_SKIP)) {
            Web.setCookie(req, resp, Web.COOKIE_SKIP, 0);
            chain.doFilter(request, response);
            return;
        }
        if (s.mode != Mode.AUTO || Web.hasCookie(req, Web.COOKIE_DIRECT) || JiraLogin.isLoggedIn(req)) {
            chain.doFilter(request, response);
            return;
        }
        boolean dashboard = "/secure/Dashboard.jspa".equals(path) || "/default.jsp".equals(path);
        if (dashboard && !s.autoOnDashboard) {
            chain.doFilter(request, response);
            return;
        }
        String rule = HeaderRules.match(s, req);
        if (rule != null) {
            log.debug("Not sent to Keycloak, rule \"{}\": {}", Web.logSafe(rule), Web.logSafe(path));
            chain.doFilter(request, response); // a bot or an Office application: what Jira gives without the plugin
            return;
        }
        if (!Oidc.reachable(s.issuerNormalized())) {
            chain.doFilter(request, response); // Keycloak is down: do not lock people out, show the standard form
            return;
        }
        String ret = Paths.returnFromLoginPage(path, Paths.params(req));
        Web.noCache(resp);
        resp.sendRedirect(req.getContextPath() + Paths.LOGIN + "?return=" + Oidc.enc(ret));
    }

    @Override
    public void destroy() {
    }
}
