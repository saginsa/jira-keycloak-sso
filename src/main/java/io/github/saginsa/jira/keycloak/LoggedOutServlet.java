package io.github.saginsa.jira.keycloak;

import com.atlassian.annotations.security.UnrestrictedAccess;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;

/**
 * /plugins/servlet/keycloak/loggedout[?portal=1] — where Keycloak sends the user after logout when Jira did not say
 * where to go. Shows the login page once without the automatic redirect, so logging out never logs you back in.
 */
@UnrestrictedAccess
public class LoggedOutServlet extends HttpServlet {

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        Web.noCache(resp);
        Web.setCookie(req, resp, Web.COOKIE_SKIP, 300);
        String ctx = req.getContextPath();
        resp.sendRedirect(ctx + ("1".equals(req.getParameter("portal")) ? Paths.PORTAL_PREFIX + "user/login" : "/login.jsp"));
    }
}
