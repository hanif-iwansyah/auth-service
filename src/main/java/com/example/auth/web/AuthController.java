package com.example.auth.web;

import com.example.auth.dto.Dtos;
import com.example.auth.service.AuthService;
import com.example.auth.service.RefreshTokenService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.UUID;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    private final AuthService authService;
    private final RefreshTokenService refreshTokenService;

    public AuthController(AuthService authService, RefreshTokenService refreshTokenService) {
        this.authService = authService;
        this
.refreshTokenService = refreshTokenService;
    }

    @PostMapping("/register")
    public ResponseEntity<Dtos.MessageResponse> register(
            @Valid @RequestBody Dtos.RegisterRequest request,
            HttpServletRequest servletRequest) {
        String ipAddress = servletRequest.getRemoteAddr();
        String userAgent = servletRequest.getHeader("User-Agent");

        authService.register(request, ipAddress, userAgent);

        Dtos.MessageResponse response = new Dtos.MessageResponse(
                "If the address can be used, a verification email will be sent."
        );
        return ResponseEntity.status(HttpStatus.ACCEPTED)
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(response);
    }

    @PostMapping("/verify-email")
    public ResponseEntity<Void> verifyEmail(
            @Valid @RequestBody Dtos.VerifyEmailRequest request,
            HttpServletRequest servletRequest) {
        String ipAddress = servletRequest.getRemoteAddr();
        String userAgent = servletRequest.getHeader("User-Agent");

        authService.verifyEmail(request, ipAddress, userAgent);

        return ResponseEntity.noContent()
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .build();
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(
            @Valid @RequestBody Dtos.LoginRequest request,
            HttpServletRequest servletRequest) {
        String ipAddress = servletRequest.getRemoteAddr();
        String userAgent = servletRequest.getHeader("User-Agent");

        AuthService.LoginResult result = authService.login(request, ipAddress, userAgent);

        if (result.mfaRequired()) {
            Dtos.MfaChallengeResponse challengeResponse = new Dtos.MfaChallengeResponse(
                    true,
                    result.mfaToken(),
                    300L
            );
            return ResponseEntity.status(HttpStatus.OK)
                    .header(HttpHeaders.CACHE_CONTROL, "no-store")
                    .body(challengeResponse);
        }

        Dtos.TokenResponse tokenResponse = new Dtos.TokenResponse(
                null,
                result.tokenResult().rawToken(),
                "Bearer",
                result.tokenResult().expiresAt().getEpochSecond()
        );
        return ResponseEntity.status(HttpStatus.OK)
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(tokenResponse);
    }

    @PostMapping("/token/refresh")
    public ResponseEntity<Dtos.TokenResponse> refresh(
            @Valid @RequestBody Dtos.RefreshTokenRequest request,
            HttpServletRequest servletRequest) {
        String ipAddress = servletRequest.getRemoteAddr();
        String userAgent = servletRequest.getHeader("User-Agent");

        RefreshTokenService.CreatedRefreshTokenResult rotatedResult = refreshTokenService.rotateRefreshToken(
                request.refreshToken(), request.toString(), ipAddress, userAgent
        );

        Dtos.TokenResponse response = new Dtos.TokenResponse(
                null,
                rotatedResult.rawToken(),
                "Bearer",
                rotatedResult.expiresAt().getEpochSecond()
        );
        return ResponseEntity.status(HttpStatus.OK)
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(response);
    }

    @PostMapping("/password/forgot")
    public ResponseEntity<Dtos.MessageResponse> forgotPassword(
            @Valid @RequestBody Dtos.ForgotPasswordRequest request,
            HttpServletRequest servletRequest) {
        String ipAddress = servletRequest.getRemoteAddr();
        String userAgent = servletRequest.getHeader("User-Agent");

        authService.forgotPassword(request, ipAddress, userAgent);

        Dtos.MessageResponse response = new Dtos.MessageResponse(
                "If the address can be used, a verification email will be sent."
        );
        return ResponseEntity.status(HttpStatus.ACCEPTED)
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(response);
    }

    @PostMapping("/password/reset")
    public ResponseEntity<Void> resetPassword(
            @Valid @RequestBody Dtos.ResetPasswordRequest request,
            HttpServletRequest servletRequest) {
        String ipAddress = servletRequest.getRemoteAddr();
        String userAgent = servletRequest.getHeader("User-Agent");

        authService.resetPassword(request, ipAddress, userAgent);

        return ResponseEntity.noContent()
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .build();
    }

    @PostMapping("/password/change")
    public ResponseEntity<Void> changePassword(
            @Valid @RequestBody Dtos.PasswordChangeRequest request,
            Authentication authentication,
            HttpServletRequest servletRequest) {
        Jwt jwt = (Jwt) authentication.getPrincipal();
        UUID userId = UUID.fromString(jwt.getSubject());
        String ipAddress = servletRequest.getRemoteAddr();
        String userAgent = servletRequest.getHeader("User-Agent");

        authService.changePassword(userId, request, ipAddress, userAgent);

        return ResponseEntity.noContent()
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .build();
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(
            @RequestBody(required = false) Dtos.LogoutRequest request,
            Authentication authentication,
            HttpServletRequest servletRequest) {
        Jwt jwt = (Jwt) authentication.getPrincipal();
        UUID userId = UUID.fromString(jwt.getSubject());
        String jti = jwt.getId();
        String refreshTokenRaw = request != null ? request.refreshToken() : null;
        String ipAddress = servletRequest.getRemoteAddr();
        String userAgent = servletRequest.getHeader("User-Agent");

        authService.logout(refreshTokenRaw, jti, userId, ipAddress, userAgent);

        return ResponseEntity.noContent()
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .build();
    }

    @PostMapping("/logout-all")
    public ResponseEntity<Void> logoutAll(
            Authentication authentication,
            HttpServletRequest servletRequest) {
        Jwt jwt = (Jwt) authentication.getPrincipal();
        UUID userId = UUID.fromString(jwt.getSubject());
        String ipAddress = servletRequest.getRemoteAddr();
        String userAgent = servletRequest.getHeader("User-Agent");

        authService.logoutAll(userId, ipAddress, userAgent);

        return ResponseEntity.noContent()
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .build();
    }
}
