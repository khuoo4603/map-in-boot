package com.mapinboot.starter.web;

// Starter UI·API 및 호스트 접근 제어가 공유하는 URL 계약
public final class MapInBootWebPaths {
    public static final String BASE = "/mapinboot";
    public static final String API = BASE + "/api";
    public static final String AUTH_API = API + "/auth";
    public static final String TEST_SUFFIX = "/test";
    public static final String TEST = BASE + TEST_SUFFIX;
    public static final String TEST_REPORT_SUFFIX = TEST_SUFFIX + "/api/report";
    public static final String TEST_STYLE_SUFFIX = TEST_SUFFIX + "/assets/development-diagnostic.css";
    public static final String TEST_SCRIPT_SUFFIX = TEST_SUFFIX + "/assets/development-diagnostic.js";
    public static final String LOGIN_STYLE_SUFFIX = "/login.css";
    public static final String LOGIN_SCRIPT_SUFFIX = "/login.js";
    public static final String LOGIN_STYLE = BASE + LOGIN_STYLE_SUFFIX;
    public static final String LOGIN_SCRIPT = BASE + LOGIN_SCRIPT_SUFFIX;
    public static final String STATUS = API + "/status";
    public static final String STATUS_SUFFIX = "/status";
    public static final String SNAPSHOT = API + "/snapshot";
    public static final String SNAPSHOT_SUFFIX = "/snapshot";
    public static final String AUTH_STATUS = AUTH_API + "/status";
    public static final String AUTH_LOGIN = AUTH_API + "/login";
    public static final String AUTH_LOGIN_SUFFIX = "/login";
    public static final String AUTH_LOGOUT = AUTH_API + "/logout";
    public static final String AUTH_LOGOUT_SUFFIX = "/logout";
    public static final String LOGO = BASE + "/assets/mapinboot_logo_transparent.png";
    public static final String MAPPING_PATTERN = BASE + "/**";

    private MapInBootWebPaths() {
    }
}
