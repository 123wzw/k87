package com.example.sql.interceptor;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletRequestWrapper;
import java.util.*;

public class MutableParameterRequestWrapper extends HttpServletRequestWrapper {

    private final Map<String, String[]> mutableParams;

    public MutableParameterRequestWrapper(HttpServletRequest request) {
        super(request);
        this.mutableParams = new HashMap<>(request.getParameterMap());
    }

    @Override
    public String getParameter(String name) {
        String[] values = mutableParams.get(name);
        if (values != null && values.length > 0) {
            return values[0];
        }
        return null;
    }

    @Override
    public Map<String, String[]> getParameterMap() {
        return Collections.unmodifiableMap(mutableParams);
    }

    @Override
    public Enumeration<String> getParameterNames() {
        return Collections.enumeration(mutableParams.keySet());
    }

    @Override
    public String[] getParameterValues(String name) {
        return mutableParams.get(name);
    }

    public void setParameter(String name, String value) {
        mutableParams.put(name, new String[]{value});
    }

    public void setParameterValues(String name, String[] values) {
        mutableParams.put(name, values);
    }

    public void removeParameter(String name) {
        mutableParams.remove(name);
    }
}
