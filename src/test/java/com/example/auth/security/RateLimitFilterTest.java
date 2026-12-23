package com.example.auth.security;

import com.example.auth.exception.ApiException;
import com.example.auth.infra.RateLimiter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.quality.Strictness;
import org.mockito.junit.jupiter.MockitoSettings;
import org.springframework.http.HttpStatus;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class RateLimitFilterTest {

    @Mock
    private RateLimiter rateLimiter;
    @Mock
    private FilterChain filterChain;
    @Mock
    private HttpServletRequest request;
    @Mock
    private HttpServletResponse response;

    private RateLimitFilter rateLimitFilter;
    private StringWriter responseWriter;

    @BeforeEach
    void setUp() throws IOException {
        rateLimitFilter = new RateLimitFilter(rateLimiter);
        responseWriter = new StringWriter();
        when(response.getWriter()).thenReturn(new PrintWriter(responseWriter));
    }

    @Test
    void doFilterInternalRequestTooLarge() throws ServletException, IOException {
        when(request.getContentLength()).thenReturn(8193);

        rateLimitFilter.doFilterInternal(request, response, filterChain);

        verify(response).setStatus(HttpStatus.BAD_REQUEST.value());
        verify(response).setContentType("application/json");
        assertTrue(responseWriter.toString().contains("REQUEST_TOO_LARGE"));
        verifyNoInteractions(filterChain);
    }

    @Test
    void doFilterInternalRegisterRateLimit() throws ServletException, IOException {
        when(request.getContentLength()).thenReturn(100);
        when(request.getRequestURI()).thenReturn("/api/v1/auth/register");
        when(request.getRemoteAddr()).thenReturn("127.0.0.1");

        rateLimitFilter.doFilterInternal(request, response, filterChain);

        verify(rateLimiter).checkRateLimit("rl:register:127.0.0.1", 5, Duration.ofHours(1));
        verify(filterChain).doFilter(request, response);
    }

    @Test
    void doFilterInternalLoginRateLimit() throws ServletException, IOException {
        when(request.getContentLength()).thenReturn(100);
        when(request.getRequestURI()).thenReturn("/api/v1/auth/login");
        when(request.getRemoteAddr()).thenReturn("127.0.0.1");
        when(request.getParameter("email")).thenReturn("TEST@EXAMPLE.COM");

        rateLimitFilter.doFilterInternal(request, response, filterChain);

        verify(rateLimiter).checkRateLimit("rl:login:ip:127.0.0.1", 10, Duration.ofMinutes(1));
        verify(rateLimiter).checkRateLimit("rl:login:email:test@example.com", 5, Duration.ofMinutes(1));
        verify(filterChain).doFilter(request, response);
    }

    @Test
    void doFilterInternalRateLimitExceededHandlesError() throws ServletException, IOException {
        when(request.getContentLength()).thenReturn(100);
        when(request.getRequestURI()).thenReturn("/api/v1/auth/register");
        when(request.getRemoteAddr()).thenReturn("127.0.0.1");
        
        doThrow(new ApiException(HttpStatus.TOO_MANY_REQUESTS, "RATE_LIMITED", "Limit exceeded"))
            .when(rateLimiter).checkRateLimit(anyString(), anyLong(), any(Duration.class));

        rateLimitFilter.doFilterInternal(request, response, filterChain);

        verify(response).setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
        assertTrue(responseWriter.toString().contains("RATE_LIMITED"));
        verifyNoInteractions(filterChain);
    }
}
