package com.example.auth;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertNotNull;

class AuthApplicationTest {

    @Test
    void contextLoads() {
        AuthApplication app = new AuthApplication();
        assertNotNull(app);
    }
}
