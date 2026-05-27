package com.example.sql.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

@Component
@ConfigurationProperties(prefix = "sql.protection.masking")
public class DataMaskingProperties {

    private boolean enabled = true;

    private Map<String, List<String>> tableColumns = new HashMap<>();

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public Map<String, List<String>> getTableColumns() {
        return tableColumns;
    }

    public void setTableColumns(Map<String, List<String>> tableColumns) {
        this.tableColumns = tableColumns;
    }

    public List<String> getAllowedColumns(String tableName) {
        if (tableName == null) {
            return null;
        }
        String lowerTableName = tableName.toLowerCase();
        for (Map.Entry<String, List<String>> entry : tableColumns.entrySet()) {
            if (entry.getKey().toLowerCase().equals(lowerTableName)) {
                return entry.getValue();
            }
        }
        return null;
    }

    public boolean needsMasking(String tableName) {
        return getAllowedColumns(tableName) != null;
    }
}
