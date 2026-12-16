package io.github.saginsa.jira.keycloak;

import com.atlassian.audit.api.AuditService;
import com.atlassian.audit.entity.AuditEvent;
import com.atlassian.audit.entity.AuditType;
import com.atlassian.audit.entity.ChangedValue;
import com.atlassian.audit.entity.CoverageArea;
import com.atlassian.audit.entity.CoverageLevel;
import com.atlassian.jira.component.ComponentAccessor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.List;

/**
 * Who changed the settings and what: in Jira's audit log (Jira adds the user, the address and the time) and, in case
 * the audit log cannot take it, the names of the changed fields in the application log. Never the client secret.
 */
final class AuditLog {

    private static final Logger log = LoggerFactory.getLogger(AuditLog.class);

    private AuditLog() {
    }

    static void settingsChanged(String user, List<Settings.Change> changes) {
        if (changes.isEmpty()) {
            return;
        }
        List<String> names = new ArrayList<>();
        for (Settings.Change c : changes) {
            names.add(c.field);
        }
        log.info("Keycloak SSO settings changed by {}: {}", Web.logSafe(user), names);
        try {
            AuditService service = ComponentAccessor.getOSGiComponentInstanceOfType(AuditService.class);
            if (service == null) {
                log.warn("Jira gave no audit log service, the change is only here");
                return;
            }
            AuditType type = AuditType.fromI18nKeys(CoverageArea.ECOSYSTEM, CoverageLevel.BASE,
                            "kcsso.admin.title", "kcsso.audit.changed")
                    .withCategoryTranslation(Web.t("kcsso.admin.title"))
                    .withActionTranslation(Web.t("kcsso.audit.changed"))
                    .build();
            List<ChangedValue> values = new ArrayList<>();
            for (Settings.Change c : changes) {
                values.add(ChangedValue.fromI18nKeys(c.label).withKeyTranslation(Web.t(c.label)).from(c.from).to(c.to).build());
            }
            service.audit(AuditEvent.builder(type).changedValues(values).build());
        } catch (RuntimeException | LinkageError e) {
            log.warn("The settings are saved, but Jira's audit log did not take the change: {}", Web.logSafe(e));
        }
    }
}
