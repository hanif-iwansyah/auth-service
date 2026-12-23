package com.example.auth.config;

import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import tools.jackson.databind.json.JsonMapper;

import java.security.SecureRandom;
import java.time.Clock;

import static org.junit.jupiter.api.Assertions.*;

class AppConfigTest {

    @Test
    void testClockBean() {
        AppConfig appConfig = new AppConfig();
        Clock clock = appConfig.clock();
        assertNotNull(clock);
        assertEquals(Clock.systemUTC().getZone(), clock.getZone());
    }

    @Test
    void testSecureRandomBean() {
        AppConfig appConfig = new AppConfig();
        SecureRandom secureRandom = appConfig.secureRandom();
        assertNotNull(secureRandom);
    }

    @Test
    void testJsonMapperBean() {
        AppConfig appConfig = new AppConfig();
        JsonMapper jsonMapper = appConfig.jsonMapper();
        assertNotNull(jsonMapper);
    }

    @Test
    void testArgon2PasswordEncoderBean() {
        AppConfig appConfig = new AppConfig();
        Argon2PasswordEncoder encoder = appConfig.argon2PasswordEncoder();
        assertNotNull(encoder);
    }
}
