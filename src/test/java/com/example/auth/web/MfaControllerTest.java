package com.example.auth.web;

import com.example.auth.domain.User;
import com.example.auth.dto.Dtos;
import com.example.auth.repository.UserRepository;
import com.example.auth.service.AuthService;
import com.example.auth.service.JwtTokenService;
import com.example.auth.service.MfaService;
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
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@ExtendWith({SpringExtension.class, MockitoExtension.class})
class MfaControllerTest {

    @MockitoBean
    private MfaService mfaService;

    @MockitoBean
    private AuthService authService;

    @MockitoBean
    private UserRepository userRepository;

    @MockitoBean
    private RefreshTokenService refreshTokenService;

    @MockitoBean
    private JwtTokenService jwtTokenService;

    @InjectMocks
    private MfaController mfaController;

    private MockMvc mockMvc;
    private JsonMapper jsonMapper;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.standaloneSetup(mfaController)
                .setControllerAdvice(new com.example.auth.exception.GlobalExceptionHandler())
                .build();
        jsonMapper = JsonMapper.builder().build();
    }

    @Test
    void enrollSuccess() throws Exception {
        UUID userId = UUID.randomUUID();
        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "ES256")
                .subject(userId.toString())
                .build();
        UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
                jwt, null, List.of(new SimpleGrantedAuthority("SCOPE_USER"))
        );

        User user = new User(userId, "test@example.com", "hash", "Name", com.example.auth.domain.Enums.UserStatus.ACTIVE, Instant.now(), Instant.now(), Instant.now());
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));

        MfaService.EnrollResult enrollResult = new MfaService.EnrollResult("secret123", "otpauth://totp/...");
        when(mfaService.enroll(user)).thenReturn(enrollResult);

        mockMvc.perform(post("/api/v1/auth/mfa/enroll")
                        .principal(authentication))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andExpect(jsonPath("$.secret").value("secret123"))
                .andExpect(jsonPath("$.otpauthUri").value("otpauth://totp/..."));

        verify(userRepository).findById(userId);
        verify(mfaService).enroll(user);
    }

    @Test
    void enrollUserNotFoundThrowsUnauthorized() throws Exception {
        UUID userId = UUID.randomUUID();
        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "ES256")
                .subject(userId.toString())
                .build();
        UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
                jwt, null, List.of(new SimpleGrantedAuthority("SCOPE_USER"))
        );

        when(userRepository.findById(userId)).thenReturn(Optional.empty());

        mockMvc.perform(post("/api/v1/auth/mfa/enroll")
                        .principal(authentication))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("UNAUTHORIZED"))
                .andExpect(jsonPath("$.message").value("User not found"));

        verify(userRepository).findById(userId);
        verifyNoInteractions(mfaService);
    }

    @Test
    void confirmSuccess() throws Exception {
        UUID userId = UUID.randomUUID();
        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "ES256")
                .subject(userId.toString())
                .build();
        UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
                jwt, null, List.of(new SimpleGrantedAuthority("SCOPE_USER"))
        );

        Dtos.MfaConfirmRequest request = new Dtos.MfaConfirmRequest("123456");
        User user = new User(userId, "test@example.com", "hash", "Name", com.example.auth.domain.Enums.UserStatus.ACTIVE, Instant.now(), Instant.now(), Instant.now());
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        when(mfaService.confirmEnrollment(user, "123456")).thenReturn(List.of("code1", "code2"));

        mockMvc.perform(post("/api/v1/auth/mfa/confirm")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(jsonMapper.writeValueAsString(request))
                        .principal(authentication))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andExpect(jsonPath("$.recoveryCodes").isArray())
                .andExpect(jsonPath("$.recoveryCodes[0]").value("code1"));

        verify(userRepository).findById(userId);
        verify(mfaService).confirmEnrollment(user, "123456");
    }

    @Test
    void confirmUserNotFoundThrowsUnauthorized() throws Exception {
        UUID userId = UUID.randomUUID();
        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "ES256")
                .subject(userId.toString())
                .build();
        UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
                jwt, null, List.of(new SimpleGrantedAuthority("SCOPE_USER"))
        );

        Dtos.MfaConfirmRequest request = new Dtos.MfaConfirmRequest("123456");
        when(userRepository.findById(userId)).thenReturn(Optional.empty());

        mockMvc.perform(post("/api/v1/auth/mfa/confirm")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(jsonMapper.writeValueAsString(request))
                        .principal(authentication))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("UNAUTHORIZED"))
                .andExpect(jsonPath("$.message").value("User not found"));

        verify(userRepository).findById(userId);
        verifyNoInteractions(mfaService);
    }

    @Test
    void verifySuccess() throws Exception {
        UUID userId = UUID.randomUUID();
        Dtos.MfaVerifyRequest request = new Dtos.MfaVerifyRequest("mfa-token-123", "123456");

        when(mfaService.validateAndConsumeMfaChallenge("mfa-token-123", "123456")).thenReturn(userId);

        User user = new User(userId, "test@example.com", "hash", "Name", com.example.auth.domain.Enums.UserStatus.ACTIVE, Instant.now(), Instant.now(), Instant.now());
        user.setRoles(Set.of(com.example.auth.domain.Enums.Role.USER));
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));

        RefreshTokenService.CreatedRefreshTokenResult tokenResult = new RefreshTokenService.CreatedRefreshTokenResult(
                "raw-refresh", UUID.randomUUID(), Instant.ofEpochSecond(3000L)
        );
        when(refreshTokenService.createRefreshToken(eq(user), isNull(), eq("127.0.0.1"), eq("TestAgent")))
                .thenReturn(tokenResult);

        JwtTokenService.IssuedAccessToken accessToken = new JwtTokenService.IssuedAccessToken(
                "access-token-jwt", "jti-123", 600L
        );
        when(jwtTokenService.generateAccessToken(eq(userId), eq(tokenResult.familyId()), eq(Set.of("USER")), eq(List.of("pwd", "otp")), any()))
                .thenReturn(accessToken);

        mockMvc.perform(post("/api/v1/auth/mfa/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(jsonMapper.writeValueAsString(request))
                        .with(req -> {
                            req.setRemoteAddr("127.0.0.1");
                            return req;
                        })
                        .header("User-Agent", "TestAgent"))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andExpect(jsonPath("$.accessToken").value("access-token-jwt"))
                .andExpect(jsonPath("$.refreshToken").value("raw-refresh"))
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.expiresIn").value(600L));

        verify(mfaService).validateAndConsumeMfaChallenge("mfa-token-123", "123456");
        verify(userRepository).findById(userId);
        verify(refreshTokenService).createRefreshToken(eq(user), isNull(), eq("127.0.0.1"), eq("TestAgent"));
        verify(jwtTokenService).generateAccessToken(eq(userId), eq(tokenResult.familyId()), eq(Set.of("USER")), eq(List.of("pwd", "otp")), any());
    }

    @Test
    void verifyUserNotFoundThrowsUnauthorized() throws Exception {
        UUID userId = UUID.randomUUID();
        Dtos.MfaVerifyRequest request = new Dtos.MfaVerifyRequest("mfa-token-123", "123456");

        when(mfaService.validateAndConsumeMfaChallenge("mfa-token-123", "123456")).thenReturn(userId);
        when(userRepository.findById(userId)).thenReturn(Optional.empty());

        mockMvc.perform(post("/api/v1/auth/mfa/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(jsonMapper.writeValueAsString(request))
                        .with(req -> {
                            req.setRemoteAddr("127.0.0.1");
                            return req;
                        })
                        .header("User-Agent", "TestAgent"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_MFA_CODE"))
                .andExpect(jsonPath("$.message").value("Invalid MFA code"));

        verify(mfaService).validateAndConsumeMfaChallenge("mfa-token-123", "123456");
        verify(userRepository).findById(userId);
        verifyNoInteractions(refreshTokenService);
        verifyNoInteractions(jwtTokenService);
    }

    @Test
    void disableSuccess() throws Exception {
        UUID userId = UUID.randomUUID();
        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "ES256")
                .subject(userId.toString())
                .build();
        UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
                jwt, null, List.of(new SimpleGrantedAuthority("SCOPE_USER"))
        );

        Dtos.MfaDisableRequest request = new Dtos.MfaDisableRequest("Password123!", "123456");
        User user = new User(userId, "test@example.com", "hash", "Name", com.example.auth.domain.Enums.UserStatus.ACTIVE, Instant.now(), Instant.now(), Instant.now());
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        doNothing().when(mfaService).disableMfa(user, "Password123!", "123456");

        mockMvc.perform(post("/api/v1/auth/mfa/disable")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(jsonMapper.writeValueAsString(request))
                        .principal(authentication))
                .andExpect(status().isNoContent())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"));

        verify(userRepository).findById(userId);
        verify(mfaService).disableMfa(user, "Password123!", "123456");
    }

    @Test
    void disableUserNotFoundThrowsUnauthorized() throws Exception {
        UUID userId = UUID.randomUUID();
        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "ES256")
                .subject(userId.toString())
                .build();
        UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
                jwt, null, List.of(new SimpleGrantedAuthority("SCOPE_USER"))
        );

        Dtos.MfaDisableRequest request = new Dtos.MfaDisableRequest("Password123!", "123456");
        when(userRepository.findById(userId)).thenReturn(Optional.empty());

        mockMvc.perform(post("/api/v1/auth/mfa/disable")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(jsonMapper.writeValueAsString(request))
                        .principal(authentication))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("UNAUTHORIZED"))
                .andExpect(jsonPath("$.message").value("User not found"));

        verify(userRepository).findById(userId);
        verifyNoInteractions(mfaService);
    }

    @Test
    void disableMfaExceptionInvalidCredentialsMapsToUnauthorized() throws Exception {
        UUID userId = UUID.randomUUID();
        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "ES256")
                .subject(userId.toString())
                .build();
        UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
                jwt, null, List.of(new SimpleGrantedAuthority("SCOPE_USER"))
        );

        Dtos.MfaDisableRequest request = new Dtos.MfaDisableRequest("WrongPassword", "123456");
        User user = new User(userId, "test@example.com", "hash", "Name", com.example.auth.domain.Enums.UserStatus.ACTIVE, Instant.now(), Instant.now(), Instant.now());
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        doThrow(new MfaService.MfaException("Invalid credentials", "INVALID_CREDENTIALS"))
                .when(mfaService).disableMfa(user, "WrongPassword", "123456");

        mockMvc.perform(post("/api/v1/auth/mfa/disable")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(jsonMapper.writeValueAsString(request))
                        .principal(authentication))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_CREDENTIALS"))
                .andExpect(jsonPath("$.message").value("Invalid credentials"));

        verify(userRepository).findById(userId);
        verify(mfaService).disableMfa(user, "WrongPassword", "123456");
    }

    @Test
    void disableMfaExceptionOtherCodeMapsToBadRequest() throws Exception {
        UUID userId = UUID.randomUUID();
        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "ES256")
                .subject(userId.toString())
                .build();
        UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
                jwt, null, List.of(new SimpleGrantedAuthority("SCOPE_USER"))
        );

        Dtos.MfaDisableRequest request = new Dtos.MfaDisableRequest("Password123!", "wrong");
        User user = new User(userId, "test@example.com", "hash", "Name", com.example.auth.domain.Enums.UserStatus.ACTIVE, Instant.now(), Instant.now(), Instant.now());
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        doThrow(new MfaService.MfaException("Invalid MFA code", "INVALID_MFA_CODE"))
                .when(mfaService).disableMfa(user, "Password123!", "wrong");

        mockMvc.perform(post("/api/v1/auth/mfa/disable")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(jsonMapper.writeValueAsString(request))
                        .principal(authentication))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_MFA_CODE"))
                .andExpect(jsonPath("$.message").value("Invalid MFA code"));

        verify(userRepository).findById(userId);
        verify(mfaService).disableMfa(user, "Password123!", "wrong");
    }
}
