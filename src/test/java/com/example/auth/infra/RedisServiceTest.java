package com.example.auth.infra;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class RedisServiceTest {

    @Mock
    private StringRedisTemplate redisTemplate;

    @Mock
    private ValueOperations<String, String> valueOperations;

    private RedisService redisService;

    @BeforeEach
    void setUp() {
        redisService = new RedisService(redisTemplate);
    }

    @Test
    void incrementAndExpireFirstTime() {
        when(redisTemplate.opsForValue()).thenReturn(valueOperations);
        when(valueOperations.increment("test-key")).thenReturn(1L);

        long count = redisService.incrementAndExpire("test-key", Duration.ofMinutes(1));

        assertEquals(1L, count);
        verify(redisTemplate).expire("test-key", Duration.ofMinutes(1));
    }

    @Test
    void incrementAndExpireSubsequentTime() {
        when(redisTemplate.opsForValue()).thenReturn(valueOperations);
        when(valueOperations.increment("test-key")).thenReturn(2L);

        long count = redisService.incrementAndExpire("test-key", Duration.ofMinutes(1));

        assertEquals(2L, count);
        verify(redisTemplate, never()).expire(anyString(), any(Duration.class));
    }

    @Test
    void incrementAndExpireNullCount() {
        when(redisTemplate.opsForValue()).thenReturn(valueOperations);
        when(valueOperations.increment("test-key")).thenReturn(null);

        long count = redisService.incrementAndExpire("test-key", Duration.ofMinutes(1));

        assertEquals(1L, count);
        verify(redisTemplate, never()).expire(anyString(), any(Duration.class));
    }

    @Test
    void incrementAndExpireFailureThrowsException() {
        when(redisTemplate.opsForValue()).thenReturn(valueOperations);
        when(valueOperations.increment("test-key")).thenThrow(new RuntimeException("Connection error"));

        assertThrows(RedisConnectionFailureException.class, () -> 
            redisService.incrementAndExpire("test-key", Duration.ofMinutes(1))
        );
    }

    @Test
    void setSuccess() {
        when(redisTemplate.opsForValue()).thenReturn(valueOperations);
        doNothing().when(valueOperations).set("key", "value", Duration.ofMinutes(5));

        assertDoesNotThrow(() -> redisService.set("key", "value", Duration.ofMinutes(5)));
        verify(valueOperations).set("key", "value", Duration.ofMinutes(5));
    }

    @Test
    void setFailureThrowsException() {
        when(redisTemplate.opsForValue()).thenReturn(valueOperations);
        doThrow(new RuntimeException("Error")).when(valueOperations).set(anyString(), anyString(), any(Duration.class));

        assertThrows(RedisConnectionFailureException.class, () -> 
            redisService.set("key", "value", Duration.ofMinutes(5))
        );
    }

    @Test
    void getSuccess() {
        when(redisTemplate.opsForValue()).thenReturn(valueOperations);
        when(valueOperations.get("key")).thenReturn("value");

        String result = redisService.get("key");
        assertEquals("value", result);
    }

    @Test
    void getFailureThrowsException() {
        when(redisTemplate.opsForValue()).thenReturn(valueOperations);
        when(valueOperations.get("key")).thenThrow(new RuntimeException("Error"));

        assertThrows(RedisConnectionFailureException.class, () -> redisService.get("key"));
    }

    @Test
    void deleteSuccess() {
        when(redisTemplate.delete("key")).thenReturn(true);

        assertDoesNotThrow(() -> redisService.delete("key"));
        verify(redisTemplate).delete("key");
    }

    @Test
    void deleteFailureThrowsException() {
        when(redisTemplate.delete("key")).thenThrow(new RuntimeException("Error"));

        assertThrows(RedisConnectionFailureException.class, () -> redisService.delete("key"));
    }

    @Test
    void hasKeyTrue() {
        when(redisTemplate.hasKey("key")).thenReturn(true);

        assertTrue(redisService.hasKey("key"));
    }

    @Test
    void hasKeyFalse() {
        when(redisTemplate.hasKey("key")).thenReturn(false);

        assertFalse(redisService.hasKey("key"));
    }

    @Test
    void hasKeyNullReturnsFalse() {
        when(redisTemplate.hasKey("key")).thenReturn(null);

        assertFalse(redisService.hasKey("key"));
    }

    @Test
    void hasKeyFailureThrowsException() {
        when(redisTemplate.hasKey("key")).thenThrow(new RuntimeException("Error"));

        assertThrows(RedisConnectionFailureException.class, () -> redisService.hasKey("key"));
    }
}
