package com.example.sql.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

@Component
@ConfigurationProperties(prefix = "sql.protection")
public class WhitelistProperties {

    private List<String> whitelist = new ArrayList<>();

    private boolean enabled = true;

    public List<String> getWhitelist() {
        return whitelist;
    }

    public void setWhitelist(List<String> whitelist) {
        this.whitelist = whitelist;
    }

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public boolean isWhitelisted(String requestUri) {
        for (String pattern : whitelist) {
            if (matchPattern(pattern, requestUri)) {
                return true;
            }
        }
        return false;
    }

    private boolean matchPattern(String pattern, String uri) {
        if (pattern.endsWith("/**")) {
            String prefix = pattern.substring(0, pattern.length() - 3);
            return uri.startsWith(prefix);
        }
        if (pattern.endsWith("/*")) {
            String prefix = pattern.substring(0, pattern.length() - 2);
            return uri.startsWith(prefix) && !uri.substring(prefix.length()).contains("/");
        }
        return pattern.equals(uri);
    }
}
