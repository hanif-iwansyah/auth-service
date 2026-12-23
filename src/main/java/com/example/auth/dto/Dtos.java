package com.example.auth.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;

public final class Dtos {

    private Dtos() {}

    public record RegisterRequest(
            @NotBlank @Email @Size(max = 254) String email,
            @NotBlank @Size(min = 12, max = 128) String password,
            @Size(max = 100) String displayName
    ) {}

    public record MessageResponse(
            String message
    ) {}

    public record VerifyEmailRequest(
            @NotBlank String token
    ) {}

    public record LoginRequest(
            @NotBlank @Email @Size(max = 254) String email,
            @NotBlank @Size(max = 128) String password,
            @Size(max = 100) String deviceName
    ) {}

    public record TokenResponse(
            String accessToken,
            String refreshToken,
            String tokenType,
            long expiresIn
    ) {}

    public record MfaChallengeResponse(
            boolean mfaRequired,
            String mfaToken,
            long expiresIn
    ) {}

    public record MfaVerifyRequest(
            @NotBlank String mfaToken,
            @NotBlank String code
    ) {}

    public record RefreshTokenRequest(
            @NotBlank String refreshToken
    ) {}

    public record ForgotPasswordRequest(
            @NotBlank @Email @Size(max = 254) String email
    ) {}

    public record ResetPasswordRequest(
            @NotBlank String token,
            @NotBlank @Size(min = 12, max = 128) String newPassword
    ) {}

    public record LogoutRequest(
            String refreshToken
    ) {}

    public record SessionDto(
            UUID sessionId,
            String deviceName,
            String ipAddress,
            Instant createdAt,
            Instant lastUsedAt,
            boolean current
    ) {}

    public record UserInfoResponse(
            UUID id,
            String email,
            String displayName,
            Set<String> roles,
            boolean mfaEnabled
    ) {}

    public record MfaEnrollResponse(
            String secret,
            String otpauthUri
    ) {}

    public record MfaConfirmRequest(
            @NotBlank String code
    ) {}

    public record MfaConfirmResponse(
            List<String> recoveryCodes
    ) {}

    public record MfaDisableRequest(
            @NotBlank String password,
            @NotBlank String code
    ) {}

    public record PasswordChangeRequest(
            @NotBlank String currentPassword,
            @NotBlank @Size(min = 12, max = 128) String newPassword
    ) {}

    public record ErrorResponse(
            String code,
            String message
    ) {}
}
