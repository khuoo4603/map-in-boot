package com.mapinboot.core.common;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.env.StandardEnvironment;

class SdkLoggingPolicyTest {

    @Test
    void enablesDetailedLogsOnlyForExplicitSdkDebugLevel() {
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                "logging.level.root", "DEBUG")));
        assertFalse(SdkLoggingPolicy.isDetailedDebugEnabled(environment));

        environment.getPropertySources().replace("test", new MapPropertySource("test", Map.of(
                "logging.level.root", "DEBUG",
                "logging.level.com.mapinboot", "DEBUG")));
        assertTrue(SdkLoggingPolicy.isDetailedDebugEnabled(environment));

        environment.getPropertySources().replace("test", new MapPropertySource("test", Map.of(
                "logging.level.root", "DEBUG",
                "logging.level.com.mapinboot", "INFO")));
        assertFalse(SdkLoggingPolicy.isDetailedDebugEnabled(environment));
    }
}
