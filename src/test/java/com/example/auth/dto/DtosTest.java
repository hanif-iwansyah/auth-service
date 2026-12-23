package com.example.auth.dto;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class DtosTest {

    @Test
    void testRegisterRequest() {
        var req = new Dtos.RegisterRequest("test@example.com", "Password123!", "Test User");
        assertEquals("test@example.com", req.email());
        assertEquals("Password123!", req.password());
        assertEquals("Test User", req.displayName());
    }

    @Test
    void testMessageResponse() {
        var resp = new Dtos.MessageResponse("Success message");
        assertEquals("Success message", resp.message());
    }

    @Test
    void testVerifyEmailRequest() {
        var req = new Dtos.VerifyEmailRequest("token123");
        assertEquals("token123", req.token());
    }

    @Test
    void testLoginRequest() {
        var req = new Dtos.LoginRequest("test@example.com", "Password123!", "Chrome");
        assertEquals("test@example.com", req.email());
        assertEquals("Password123!", req.password());
        assertEquals("Chrome", req.deviceName());
    }

    @Test
    void testTokenResponse() {
        var resp = new Dtos.TokenResponse("access-token", "refresh-token", "Bearer", 3600L);
        assertEquals("access-token", resp.accessToken());
        assertEquals("refresh-token", resp.refreshToken());
        assertEquals("Bearer", resp.tokenType());
        assertEquals(3600L, resp.expiresIn());
    }

    @Test
    void testMfaChallengeResponse() {
        var resp = new Dtos.MfaChallengeResponse(true, "mfa-token", 300L);
        assertTrue(resp.mfaRequired());
        assertEquals("mfa-token", resp.mfaToken());
        assertEquals(300L, resp.expiresIn());
    }

    @Test
    void testMfaVerifyRequest() {
        var req = new Dtos.MfaVerifyRequest("mfa-token", "123456");
        assertEquals("mfa-token", req.mfaToken());
        assertEquals("123456", req.code());
    }

    @Test
    void testRefreshTokenRequest() {
        var req = new Dtos.RefreshTokenRequest("refresh-token");
        assertEquals("refresh-token", req.refreshToken());
    }

    @Test
    void testForgotPasswordRequest() {
        var req = new Dtos.ForgotPasswordRequest("test@example.com");
        assertEquals("test@example.com", req.email());
    }

    @Test
    void testResetPasswordRequest() {
        var req = new Dtos.ResetPasswordRequest("reset-token", "NewPassword123!");
        assertEquals("reset-token", req.token());
        assertEquals("NewPassword123!", req.newPassword());
    }

    @Test
    void testLogoutRequest() {
        var req = new Dtos.LogoutRequest("refresh-token");
        assertEquals("refresh-token", req.refreshToken());
    }

    @Test
    void testSessionDto() {
        UUID id = UUID.randomUUID();
        Instant now = Instant.now();
        var dto = new Dtos.SessionDto(id, "Device", "127.0.0.1", now, now, true);
        assertEquals(id, dto.sessionId());
        assertEquals("Device", dto.deviceName());
        assertEquals("127.0.0.1", dto.ipAddress());
        assertEquals(now, dto.createdAt());
        assertEquals(now, dto.lastUsedAt());
        assertTrue(dto.current());
    }

    @Test
    void testUserInfoResponse() {
        UUID id = UUID.randomUUID();
        var resp = new Dtos.UserInfoResponse(id, "test@example.com", "Name", Set.of("USER"), true);
        assertEquals(id, resp.id());
        assertEquals("test@example.com", resp.email());
        assertEquals("Name", resp.displayName());
        assertEquals(1, resp.roles().size());
        assertTrue(resp.roles().contains("USER"));
        assertTrue(resp.mfaEnabled());
    }

    @Test
    void testMfaEnrollResponse() {
        var resp = new Dtos.MfaEnrollResponse("secret", "otpauth://totp/...");
        assertEquals("secret", resp.secret());
        assertEquals("otpauth://totp/...", resp.otpauthUri());
    }

    @Test
    void testMfaConfirmRequest() {
        var req = new Dtos.MfaConfirmRequest("123456");
        assertEquals("123456", req.code());
    }

    @Test
    void testMfaConfirmResponse() {
        var resp = new Dtos.MfaConfirmResponse(List.of("code1", "code2"));
        assertEquals(2, resp.recoveryCodes().size());
        assertEquals("code1", resp.recoveryCodes().get(0));
    }

    @Test
    void testMfaDisableRequest() {
        var req = new Dtos.MfaDisableRequest("Password123!", "123456");
        assertEquals("Password123!", req.password());
        assertEquals("123456", req.code());
    }

    @Test
    void testPasswordChangeRequest() {
        var req = new Dtos.PasswordChangeRequest("OldPassword123!", "NewPassword123!");
        assertEquals("OldPassword123!", req.currentPassword());
        assertEquals("NewPassword123!", req.newPassword());
    }

    @Test
    void testErrorResponse() {
        var resp = new Dtos.ErrorResponse("BAD_REQUEST", "Invalid input");
        assertEquals("BAD_REQUEST", resp.code());
        assertEquals("Invalid input", resp.message());
    }
}
