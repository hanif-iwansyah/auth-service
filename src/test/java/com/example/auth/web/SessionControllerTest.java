package com.example.auth.web;

import com.example.auth.dto.Dtos;
import com.example.auth.exception.ApiException;
import com.example.auth.service.SessionService;
import tools.jackson.databind.json.JsonMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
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

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@ExtendWith({SpringExtension.class, MockitoExtension.class})
class SessionControllerTest {

    @MockitoBean
    private SessionService sessionService;

    @InjectMocks
    private SessionController sessionController;

    private MockMvc mockMvc;
    private JsonMapper jsonMapper;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.standaloneSetup(sessionController)
                .setControllerAdvice(new com.example.auth.exception.GlobalExceptionHandler())
                .build();
        jsonMapper = JsonMapper.builder().build();
    }

    @Test
    void getSessionsSuccess() throws Exception {
        UUID userId = UUID.randomUUID();
        UUID familyId = UUID.randomUUID();

        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "ES256")
                .subject(userId.toString())
                .claim("sid", familyId.toString())
                .build();

        UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
                jwt, null, List.of(new SimpleGrantedAuthority("SCOPE_USER"))
        );

        Instant now = Instant.now();
        Dtos.SessionDto sessionDto = new Dtos.SessionDto(
                familyId, "Chrome", "127.0.0.1", now, now, true
        );

        when(sessionService.getUserSessions(userId, familyId)).thenReturn(List.of(sessionDto));

        mockMvc.perform(get("/api/v1/auth/sessions")
                        .principal(authentication))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andExpect(jsonPath("$").isArray())
                .andExpect(jsonPath("$[0].sessionId").value(familyId.toString()))
                .andExpect(jsonPath("$[0].deviceName").value("Chrome"))
                .andExpect(jsonPath("$[0].ipAddress").value("127.0.0.1"))
                .andExpect(jsonPath("$[0].current").value(true));

        verify(sessionService).getUserSessions(userId, familyId);
    }

    @Test
    void revokeSessionSuccess() throws Exception {
        UUID userId = UUID.randomUUID();
        UUID familyId = UUID.randomUUID();
        UUID targetSessionId = UUID.randomUUID();

        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "ES256")
                .subject(userId.toString())
                .claim("sid", familyId.toString())
                .build();

        UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
                jwt, null, List.of(new SimpleGrantedAuthority("SCOPE_USER"))
        );

        doNothing().when(sessionService).revokeSession(eq(userId), eq(targetSessionId), anyString(), anyString());

        mockMvc.perform(delete("/api/v1/auth/sessions/{sessionId}", targetSessionId)
                        .principal(authentication)
                        .with(request -> {
                            request.setRemoteAddr("192.168.1.50");
                            return request;
                        })
                        .header("User-Agent", "TestAgent"))
                .andExpect(status().isNoContent())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"));

        verify(sessionService).revokeSession(eq(userId), eq(targetSessionId), eq("192.168.1.50"), eq("TestAgent"));
    }

    @Test
    void revokeSessionNotFoundThrowsNotFound() throws Exception {
        UUID userId = UUID.randomUUID();
        UUID familyId = UUID.randomUUID();
        UUID targetSessionId = UUID.randomUUID();

        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "ES256")
                .subject(userId.toString())
                .claim("sid", familyId.toString())
                .build();

        UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
                jwt, null, List.of(new SimpleGrantedAuthority("SCOPE_USER"))
        );

        doThrow(new ApiException(HttpStatus.NOT_FOUND, "SESSION_NOT_FOUND", "Session not found"))
                .when(sessionService).revokeSession(eq(userId), eq(targetSessionId), anyString(), anyString());

        mockMvc.perform(delete("/api/v1/auth/sessions/{sessionId}", targetSessionId)
                        .principal(authentication)
                        .with(request -> {
                            request.setRemoteAddr("127.0.0.1");
                            return request;
                        })
                        .header("User-Agent", "Agent"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("SESSION_NOT_FOUND"))
                .andExpect(jsonPath("$.message").value("Session not found"));

        verify(sessionService).revokeSession(eq(userId), eq(targetSessionId), eq("127.0.0.1"), eq("Agent"));
    }
}
