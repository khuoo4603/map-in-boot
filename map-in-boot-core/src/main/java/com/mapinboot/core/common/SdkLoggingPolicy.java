package com.mapinboot.core.common;

import org.springframework.core.env.Environment;

// SDK 상세 진단의 명시적 DEBUG 설정 확인
public final class SdkLoggingPolicy {
    private SdkLoggingPolicy() {
    }

    public static boolean isDetailedDebugEnabled(Environment environment) {
        return environment != null
                && "DEBUG".equalsIgnoreCase(environment.getProperty("logging.level.com.mapinboot"));
    }
}
