package com.example.auth.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import java.util.List;

@ConfigurationProperties(prefix = "auth")
public record AuthProperties(
        String issuer,
        String audience,
        int accessTokenLifetimeMinutes,
        int refreshTokenAbsoluteLifetimeDays,
        int refreshTokenIdleLifetimeDays,
        String keyEncryptionSecret,
        String bootstrapAdminEmail,
        String bootstrapAdminPassword,
        Cors cors,
        Kafka kafka
) {
    public record Cors(
            List<String> allowedOrigins
    ) {}

    public record Kafka(
            String eventsTopic,
            String notificationsTopic
    ) {}
}
