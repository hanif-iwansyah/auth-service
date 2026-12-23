package com.example.auth.security;

import com.example.auth.exception.ApiException;
import com.example.auth.infra.RateLimiter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Duration;

@Component
public class RateLimitFilter extends OncePerRequestFilter {

    private final RateLimiter rateLimiter;

    public RateLimitFilter(RateLimiter rateLimiter) {
        this.rateLimiter = rateLimiter;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {

        if (request.getContentLength() > 8192) {
            handleError(response, new ApiException(HttpStatus.BAD_REQUEST, "REQUEST_TOO_LARGE", "Request body too large."));
            return;
        }

        try {
            String path = request.getRequestURI();
            String ip = request.getRemoteAddr();

            if (path.startsWith("/api/v1/auth/register")) {
                rateLimiter.checkRateLimit("rl:register:" + ip, 5, Duration.ofHours(1));
            } else if (path.startsWith("/api/v1/auth/login")) {
                rateLimiter.checkRateLimit("rl:login:ip:" + ip, 10, Duration.ofMinutes(1));
                String email = request.getParameter("email");
                if (email != null && !email.isBlank()) {
                    rateLimiter.checkRateLimit("rl:login:email:" + email.trim().toLowerCase(), 5, Duration.ofMinutes(1));
                }
            } else if (path.startsWith("/api/v1/auth/password/forgot")) {
                String email = request.getParameter("email");
                if (email != null && !email.isBlank()) {
                    rateLimiter.checkRateLimit("rl:forgot:" + email.trim().toLowerCase(), 3, Duration.ofHours(1));
                }
            } else if (path.startsWith("/api/v1/auth/mfa/verify")) {
                String mfaToken = request.getParameter("mfaToken");
                if (mfaToken != null && !mfaToken.isBlank()) {
                    rateLimiter.checkRateLimit("rl:mfa:" + mfaToken, 5, Duration.ofMinutes(5));
                }
            }

            filterChain.doFilter(request, response);
        } catch (ApiException ex) {
            handleError(response, ex);
        }
    }

    private void handleError(HttpServletResponse response, ApiException ex) throws IOException {
        response.setStatus(ex.getStatus().value());
        response.setContentType("application/json");
        response.setCharacterEncoding("UTF-8");
        response.getWriter().write(String.format("{\"code\":\"%s\",\"message\":\"%s\"}", ex.getCode(), ex.getMessage()));
    }
}
