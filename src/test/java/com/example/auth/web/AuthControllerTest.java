package com.example.auth.web;

import com.example.auth.dto.Dtos;
import com.example.auth.service.AuthService;
import com.example.auth.service.RefreshTokenService;
import tools.jackson.databind.json.JsonMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.junit.jupiter.SpringExtension;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@ExtendWith({SpringExtension.class, MockitoExtension.class})
class AuthControllerTest {

    @MockitoBean
    private AuthService authService;

    @MockitoBean
    private RefreshTokenService refreshTokenService;

    @InjectMocks
    private AuthController authController;

    private MockMvc mockMvc;
    private JsonMapper jsonMapper;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.standaloneSetup(authController).build();
        jsonMapper = JsonMapper.builder().build();
    }

    @Test
    void registerSuccess() throws Exception {
        Dtos.RegisterRequest request = new Dtos.RegisterRequest("test@example.com", "Password123!", "Test User");

        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(jsonMapper.writeValueAsString(request))
                        .with(request1 -> {
                            request1.setRemoteAddr("127.0.0.1");
                            return request1;
                        })
                        .header("User-Agent", "TestAgent"))
                .andExpect(status().isAccepted())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andExpect(jsonPath("$.message").value("If the address can be used, a verification email will be sent."));

        verify(authService).register(any(Dtos.RegisterRequest.class), eq("127.0.0.1"), eq("TestAgent"));
    }

    @Test
    void verifyEmailSuccess() throws Exception {
        Dtos.VerifyEmailRequest request = new Dtos.VerifyEmailRequest("verification-token");

        mockMvc.perform(post("/api/v1/auth/verify-email")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(jsonMapper.writeValueAsString(request))
                        .with(request1 -> {
                            request1.setRemoteAddr("127.0.0.1");
                            return request1;
                        })
                        .header("User-Agent", "TestAgent"))
                .andExpect(status().isNoContent())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"));

        verify(authService).verifyEmail(any(Dtos.VerifyEmailRequest.class), eq("127.0.0.1"), eq("TestAgent"));
    }

    @Test
    void loginSuccessWithoutMfa() throws Exception {
        Dtos.LoginRequest request = new Dtos.LoginRequest("test@example.com", "Password123!", "Chrome");
        RefreshTokenService.CreatedRefreshTokenResult tokenResult = new RefreshTokenService.CreatedRefreshTokenResult(
                "raw-refresh-token", UUID.randomUUID(), Instant.ofEpochSecond(1000L)
        );
        AuthService.LoginResult loginResult = new AuthService.LoginResult(false, null, tokenResult);

        when(authService.login(any(Dtos.LoginRequest.class), eq("127.0.0.1"), eq("TestAgent")))
                .thenReturn(loginResult);

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(jsonMapper.writeValueAsString(request))
                        .with(request1 -> {
                            request1.setRemoteAddr("127.0.0.1");
                            return request1;
                        })
                        .header("User-Agent", "TestAgent"))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andExpect(jsonPath("$.refreshToken").value("raw-refresh-token"))
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.expiresIn").value(1000L));
    }

    @Test
    void loginSuccessWithMfa() throws Exception {
        Dtos.LoginRequest request = new Dtos.LoginRequest("test@example.com", "Password123!", "Chrome");
        AuthService.LoginResult loginResult = new AuthService.LoginResult(true, "mfa-token-123", null);

        when(authService.login(any(Dtos.LoginRequest.class), eq("127.0.0.1"), eq("TestAgent")))
                .thenReturn(loginResult);

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(jsonMapper.writeValueAsString(request))
                        .with(request1 -> {
                            request1.setRemoteAddr("127.0.0.1");
                            return request1;
                        })
                        .header("User-Agent", "TestAgent"))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andExpect(jsonPath("$.mfaRequired").value(true))
                .andExpect(jsonPath("$.mfaToken").value("mfa-token-123"))
                .andExpect(jsonPath("$.expiresIn").value(300L));
    }

    @Test
    void refreshSuccess() throws Exception {
        Dtos.RefreshTokenRequest request = new Dtos.RefreshTokenRequest("old-refresh-token");
        RefreshTokenService.CreatedRefreshTokenResult rotatedResult = new RefreshTokenService.CreatedRefreshTokenResult(
                "new-refresh-token", UUID.randomUUID(), Instant.ofEpochSecond(2000L)
        );

        when(refreshTokenService.rotateRefreshToken(eq("old-refresh-token"), anyString(), eq("127.0.0.1"), eq("TestAgent")))
                .thenReturn(rotatedResult);

        mockMvc.perform(post("/api/v1/auth/token/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(jsonMapper.writeValueAsString(request))
                        .with(request1 -> {
                            request1.setRemoteAddr("127.0.0.1");
                            return request1;
                        })
                        .header("User-Agent", "TestAgent"))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andExpect(jsonPath("$.refreshToken").value("new-refresh-token"))
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.expiresIn").value(2000L));
    }

    @Test
    void forgotPasswordSuccess() throws Exception {
        Dtos.ForgotPasswordRequest request = new Dtos.ForgotPasswordRequest("test@example.com");

        mockMvc.perform(post("/api/v1/auth/password/forgot")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(jsonMapper.writeValueAsString(request))
                        .with(request1 -> {
                            request1.setRemoteAddr("127.0.0.1");
                            return request1;
                        })
                        .header("User-Agent", "TestAgent"))
                .andExpect(status().isAccepted())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andExpect(jsonPath("$.message").value("If the address can be used, a verification email will be sent."));

        verify(authService).forgotPassword(any(Dtos.ForgotPasswordRequest.class), eq("127.0.0.1"), eq("TestAgent"));
    }

    @Test
    void resetPasswordSuccess() throws Exception {
        Dtos.ResetPasswordRequest request = new Dtos.ResetPasswordRequest("reset-token", "NewPassword123!");

        mockMvc.perform(post("/api/v1/auth/password/reset")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(jsonMapper.writeValueAsString(request))
                        .with(request1 -> {
                            request1.setRemoteAddr("127.0.0.1");
                            return request1;
                        })
                        .header("User-Agent", "TestAgent"))
                .andExpect(status().isNoContent())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"));

        verify(authService).resetPassword(any(Dtos.ResetPasswordRequest.class), eq("127.0.0.1"), eq("TestAgent"));
    }

    @Test
    void changePasswordSuccess() throws Exception {
        UUID userId = UUID.randomUUID();
        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "ES256")
                .subject(userId.toString())
                .build();
        UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
                jwt, null, List.of(new SimpleGrantedAuthority("SCOPE_USER"))
        );

        Dtos.PasswordChangeRequest request = new Dtos.PasswordChangeRequest("OldPassword123!", "NewPassword123!");

        mockMvc.perform(post("/api/v1/auth/password/change")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(jsonMapper.writeValueAsString(request))
                        .principal(authentication)
                        .with(request1 -> {
                            request1.setRemoteAddr("127.0.0.1");
                            return request1;
                        })
                        .header("User-Agent", "TestAgent"))
                .andExpect(status().isNoContent())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"));

        verify(authService).changePassword(eq(userId), any(Dtos.PasswordChangeRequest.class), eq("127.0.0.1"), eq("TestAgent"));
    }

    @Test
    void logoutSuccessWithRequest() throws Exception {
        UUID userId = UUID.randomUUID();
        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "ES256")
                .subject(userId.toString())
                .claim("jti", "jti-123")
                .build();
        UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
                jwt, null, List.of(new SimpleGrantedAuthority("SCOPE_USER"))
        );

        Dtos.LogoutRequest request = new Dtos.LogoutRequest("refresh-token-to-logout");

        mockMvc.perform(post("/api/v1/auth/logout")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(jsonMapper.writeValueAsString(request))
                        .principal(authentication)
                        .with(request1 -> {
                            request1.setRemoteAddr("127.0.0.1");
                            return request1;
                        })
                        .header("User-Agent", "TestAgent"))
                .andExpect(status().isNoContent())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"));

        verify(authService).logout(eq("refresh-token-to-logout"), eq("jti-123"), eq(userId), eq("127.0.0.1"), eq("TestAgent"));
    }

    @Test
    void logoutSuccessWithoutRequest() throws Exception {
        UUID userId = UUID.randomUUID();
        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "ES256")
                .subject(userId.toString())
                .claim("jti", "jti-123")
                .build();
        UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
                jwt, null, List.of(new SimpleGrantedAuthority("SCOPE_USER"))
        );

        mockMvc.perform(post("/api/v1/auth/logout")
                        .principal(authentication)
                        .with(request1 -> {
                            request1.setRemoteAddr("127.0.0.1");
                            return request1;
                        })
                        .header("User-Agent", "TestAgent"))
                .andExpect(status().isNoContent())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"));

        verify(authService).logout(eq(null), eq("jti-123"), eq(userId), eq("127.0.0.1"), eq("TestAgent"));
    }

    @Test
    void logoutAllSuccess() throws Exception {
        UUID userId = UUID.randomUUID();
        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "ES256")
                .subject(userId.toString())
                .build();
        UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
                jwt, null, List.of(new SimpleGrantedAuthority("SCOPE_USER"))
        );

        mockMvc.perform(post("/api/v1/auth/logout-all")
                        .principal(authentication)
                        .with(request1 -> {
                            request1.setRemoteAddr("127.0.0.1");
                            return request1;
                        })
                        .header("User-Agent", "TestAgent"))
                .andExpect(status().isNoContent())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"));

        verify(authService).logoutAll(eq(userId), eq("127.0.0.1"), eq("TestAgent"));
    }
}
