package com.example.auth.infra;

import com.example.auth.exception.ApiException;
import org.springframework.http.HttpStatus;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.stereotype.Service;

import java.time.Duration;

@Service
public class RateLimiter {

    private final RedisService redisService;

    public RateLimiter(RedisService redisService) {
        this.redisService = redisService;
    }

    public void checkRateLimit(String key, long maxAttempts, Duration window) {
        try {
            long count = redisService.incrementAndExpire(key, window);
            if (count > maxAttempts) {
                long retryAfterSeconds = window.getSeconds();
                throw new ApiException(
                        HttpStatus.TOO_MANY_REQUESTS,
                        "RATE_LIMITED",
                        "Rate limit exceeded. Retry after " + retryAfterSeconds + " seconds."
                );
            }
        } catch (RedisConnectionFailureException ex) {
            throw new ApiException(
                    HttpStatus.SERVICE_UNAVAILABLE,
                    "SERVICE_UNAVAILABLE",
                    "Service temporarily unavailable"
            );
        }
    }
}
