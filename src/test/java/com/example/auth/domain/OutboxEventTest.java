package com.example.auth.domain;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class OutboxEventTest {

    @Test
    void testOutboxEventParameterizedConstructorAndGetters() {
        UUID id = UUID.randomUUID();
        Instant now = Instant.now();
        OutboxEvent event = new OutboxEvent(
                id,
                "auth.events.v1",
                "user.registered",
                "{\"userId\":\"123\"}",
                now
        );

        assertEquals(id, event.getId());
        assertEquals("auth.events.v1", event.getTopic());
        assertEquals("user.registered", event.getEventKey());
        assertEquals("{\"userId\":\"123\"}", event.getPayload());
        assertEquals(now, event.getCreatedAt());
        assertNull(event.getPublishedAt());
    }

    @Test
    void testOutboxEventSettersAndMutations() {
        UUID id = UUID.randomUUID();
        Instant now = Instant.now();
        Instant published = now.plusSeconds(5);

        OutboxEvent event = new OutboxEvent();
        event.setId(id);
        event.setTopic("auth.notifications.v1");
        event.setEventKey("password.reset");
        event.setPayload("{\"token\":\"abc\"}");
        event.setCreatedAt(now);
        event.setPublishedAt(published);

        assertEquals(id, event.getId());
        assertEquals("auth.notifications.v1", event.getTopic());
        assertEquals("password.reset", event.getEventKey());
        assertEquals("{\"token\":\"abc\"}", event.getPayload());
        assertEquals(now, event.getCreatedAt());
        assertEquals(published, event.getPublishedAt());
    }
}
