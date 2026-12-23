package com.example.auth.web;

import com.example.auth.exception.ApiException;
import com.example.auth.service.AdminService;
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

import java.util.List;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@ExtendWith({SpringExtension.class, MockitoExtension.class})
class AdminControllerTest {

    @MockitoBean
    private AdminService adminService;

    @InjectMocks
    private AdminController adminController;

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.standaloneSetup(adminController)
                .setControllerAdvice(new com.example.auth.exception.GlobalExceptionHandler())
                .build();
    }

    @Test
    void lockUserSuccess() throws Exception {
        UUID adminId = UUID.randomUUID();
        UUID targetId = UUID.randomUUID();

        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "ES256")
                .subject(adminId.toString())
                .build();

        UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
                jwt, null, List.of(new SimpleGrantedAuthority("SCOPE_ADMIN"))
        );

        doNothing().when(adminService).lockUser(eq(adminId), eq(targetId), anyString(), anyString());

        mockMvc.perform(post("/api/v1/admin/users/{id}/lock", targetId)
                        .principal(authentication)
                        .with(request -> {
                            request.setRemoteAddr("127.0.0.1");
                            return request;
                        })
                        .header("User-Agent", "AdminAgent"))
                .andExpect(status().isNoContent())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"));

        verify(adminService).lockUser(eq(adminId), eq(targetId), eq("127.0.0.1"), eq("AdminAgent"));
    }

    @Test
    void lockUserNotFoundThrowsNotFound() throws Exception {
        UUID adminId = UUID.randomUUID();
        UUID targetId = UUID.randomUUID();

        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "ES256")
                .subject(adminId.toString())
                .build();

        UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
                jwt, null, List.of(new SimpleGrantedAuthority("SCOPE_ADMIN"))
        );

        doThrow(new ApiException(HttpStatus.NOT_FOUND, "USER_NOT_FOUND", "User not found"))
                .when(adminService).lockUser(eq(adminId), eq(targetId), anyString(), anyString());

        mockMvc.perform(post("/api/v1/admin/users/{id}/lock", targetId)
                        .principal(authentication)
                        .with(request -> {
                            request.setRemoteAddr("127.0.0.1");
                            return request;
                        })
                        .header("User-Agent", "AdminAgent"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("USER_NOT_FOUND"))
                .andExpect(jsonPath("$.message").value("User not found"));

        verify(adminService).lockUser(eq(adminId), eq(targetId), eq("127.0.0.1"), eq("AdminAgent"));
    }

    @Test
    void unlockUserSuccess() throws Exception {
        UUID adminId = UUID.randomUUID();
        UUID targetId = UUID.randomUUID();

        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "ES256")
                .subject(adminId.toString())
                .build();

        UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
                jwt, null, List.of(new SimpleGrantedAuthority("SCOPE_ADMIN"))
        );

        doNothing().when(adminService).unlockUser(eq(adminId), eq(targetId), anyString(), anyString());

        mockMvc.perform(post("/api/v1/admin/users/{id}/unlock", targetId)
                        .principal(authentication)
                        .with(request -> {
                            request.setRemoteAddr("127.0.0.1");
                            return request;
                        })
                        .header("User-Agent", "AdminAgent"))
                .andExpect(status().isNoContent())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"));

        verify(adminService).unlockUser(eq(adminId), eq(targetId), eq("127.0.0.1"), eq("AdminAgent"));
    }

    @Test
    void unlockUserNotFoundThrowsNotFound() throws Exception {
        UUID adminId = UUID.randomUUID();
        UUID targetId = UUID.randomUUID();

        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "ES256")
                .subject(adminId.toString())
                .build();

        UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
                jwt, null, List.of(new SimpleGrantedAuthority("SCOPE_ADMIN"))
        );

        doThrow(new ApiException(HttpStatus.NOT_FOUND, "USER_NOT_FOUND", "User not found"))
                .when(adminService).unlockUser(eq(adminId), eq(targetId), anyString(), anyString());

        mockMvc.perform(post("/api/v1/admin/users/{id}/unlock", targetId)
                        .principal(authentication)
                        .with(request -> {
                            request.setRemoteAddr("127.0.0.1");
                            return request;
                        })
                        .header("User-Agent", "AdminAgent"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("USER_NOT_FOUND"))
                .andExpect(jsonPath("$.message").value("User not found"));

        verify(adminService).unlockUser(eq(adminId), eq(targetId), eq("127.0.0.1"), eq("AdminAgent"));
    }
}
