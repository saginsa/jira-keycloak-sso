package io.github.saginsa.jira.keycloak;

import com.atlassian.json.marshal.Jsonable;
import com.atlassian.webresource.api.data.WebResourceDataProvider;
import com.nimbusds.jose.util.JSONObjectUtils;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/** Gives the button script what it needs: mode, button text, sign-in address. */
public class ConfigDataProvider implements WebResourceDataProvider {

    @Override
    public Jsonable get() {
        Settings s = SettingsStore.effective();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("mode", s.mode.name());
        m.put("portal", s.portal);
        m.put("loginPath", Paths.LOGIN);
        m.put("button", s.buttonText.trim().isEmpty() ? Web.t("kcsso.button.default") : s.buttonText.trim());
        m.put("or", Web.t("kcsso.button.or"));
        String json = JSONObjectUtils.toJSONString(m);
        return writer -> writer.write(json);
    }
}
