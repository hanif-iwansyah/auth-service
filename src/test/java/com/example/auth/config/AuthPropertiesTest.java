package com.example.auth.config;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

class AuthPropertiesTest {

    @Test
    void testAuthPropertiesRecordCreationAndAccessors() {
        AuthProperties.Cors cors = new AuthProperties.Cors(List.of("http://localhost:3000"));
        AuthProperties.Kafka kafka = new AuthProperties.Kafka("auth.events.v1", "auth.notifications.v1");

        AuthProperties properties = new AuthProperties(
                "https://auth.example.com",
                "https://api.example.com",
                15,
                30,
                7,
                "secret-key",
                "admin@example.com",
                "password123",
                cors,
                kafka
        );

        assertEquals("https://auth.example.com", properties.issuer());
        assertEquals("https://api.example.com", properties.audience());
        assertEquals(15, properties.accessTokenLifetimeMinutes());
        assertEquals(30, properties.refreshTokenAbsoluteLifetimeDays());
        assertEquals(7, properties.refreshTokenIdleLifetimeDays());
        assertEquals("secret-key", properties.keyEncryptionSecret());
        assertEquals("admin@example.com", properties.bootstrapAdminEmail());
        assertEquals("password123", properties.bootstrapAdminPassword());
        assertNotNull(properties.cors());
        assertEquals(1, properties.cors().allowedOrigins().size());
        assertEquals("http://localhost:3000", properties.cors().allowedOrigins().get(0));
        assertNotNull(properties.kafka());
        assertEquals("auth.events.v1", properties.kafka().eventsTopic());
        assertEquals("auth.notifications.v1", properties.kafka().notificationsTopic());
    }

    @Test
    void testCorsNestedRecord() {
        AuthProperties.Cors cors = new AuthProperties.Cors(List.of("https://example.com"));
        assertNotNull(cors.allowedOrigins());
        assertEquals(1, cors.allowedOrigins().size());
        assertEquals("https://example.com", cors.allowedOrigins().get(0));
    }

    @Test
    void testKafkaNestedRecord() {
        AuthProperties.Kafka kafka = new AuthProperties.Kafka("events", "notifications");
        assertEquals("events", kafka.eventsTopic());
        assertEquals("notifications", kafka.notificationsTopic());
    }
}
