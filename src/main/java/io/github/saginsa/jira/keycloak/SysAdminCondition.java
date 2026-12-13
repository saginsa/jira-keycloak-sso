package io.github.saginsa.jira.keycloak;

import com.atlassian.jira.component.ComponentAccessor;
import com.atlassian.jira.permission.GlobalPermissionKey;
import com.atlassian.jira.user.ApplicationUser;
import com.atlassian.plugin.PluginParseException;
import com.atlassian.plugin.web.Condition;

import java.util.Map;

/** Shows the settings link to system administrators only. No Spring wiring needed. */
public class SysAdminCondition implements Condition {

    @Override
    public void init(Map<String, String> params) throws PluginParseException {
    }

    @Override
    public boolean shouldDisplay(Map<String, Object> context) {
        ApplicationUser u = ComponentAccessor.getJiraAuthenticationContext().getLoggedInUser();
        return u != null && ComponentAccessor.getGlobalPermissionManager().hasPermission(GlobalPermissionKey.SYSTEM_ADMIN, u);
    }
}
