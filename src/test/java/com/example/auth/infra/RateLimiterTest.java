package com.example.auth.infra;

import com.example.auth.exception.ApiException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.http.HttpStatus;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class RateLimiterTest {

    @Mock
    private RedisService redisService;

    private RateLimiter rateLimiter;

    @BeforeEach
    void setUp() {
        rateLimiter = new RateLimiter(redisService);
    }

    @Test
    void checkRateLimitSuccessWithinLimit() {
        String key = "rate:test@example.com";
        long maxAttempts = 5;
        Duration window = Duration.ofMinutes(1);

        when(redisService.incrementAndExpire(key, window)).thenReturn(3L);

        assertDoesNotThrow(() -> rateLimiter.checkRateLimit(key, maxAttempts, window));
        verify(redisService).incrementAndExpire(key, window);
    }

    @Test
    void checkRateLimitExceededThrowsApiException() {
        String key = "rate:test@example.com";
        long maxAttempts = 5;
        Duration window = Duration.ofMinutes(1);

        when(redisService.incrementAndExpire(key, window)).thenReturn(6L);

        ApiException ex = assertThrows(ApiException.class, () -> 
            rateLimiter.checkRateLimit(key, maxAttempts, window)
        );

        assertEquals(HttpStatus.TOO_MANY_REQUESTS, ex.getStatus());
        assertEquals("RATE_LIMITED", ex.getCode());
        assertEquals("Rate limit exceeded. Retry after 60 seconds.", ex.getMessage());
        verify(redisService).incrementAndExpire(key, window);
    }

    @Test
    void checkRateLimitRedisFailureThrowsServiceUnavailable() {
        String key = "rate:test@example.com";
        long maxAttempts = 5;
        Duration window = Duration.ofMinutes(1);

        when(redisService.incrementAndExpire(key, window))
                .thenThrow(new RedisConnectionFailureException("Connection lost"));

        ApiException ex = assertThrows(ApiException.class, () -> 
            rateLimiter.checkRateLimit(key, maxAttempts, window)
        );

        assertEquals(HttpStatus.SERVICE_UNAVAILABLE, ex.getStatus());
        assertEquals("SERVICE_UNAVAILABLE", ex.getCode());
        assertEquals("Service temporarily unavailable", ex.getMessage());
        verify(redisService).incrementAndExpire(key, window);
    }
}
