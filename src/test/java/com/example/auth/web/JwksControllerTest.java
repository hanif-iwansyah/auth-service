package com.example.auth.web;

import com.example.auth.service.SigningKeyService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.junit.jupiter.SpringExtension;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.Map;

import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@ExtendWith({SpringExtension.class, MockitoExtension.class})
class JwksControllerTest {

    @MockitoBean
    private SigningKeyService signingKeyService;

    @InjectMocks
    private JwksController jwksController;

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.standaloneSetup(jwksController).build();
    }

    @Test
    void getJwksSuccess() throws Exception {
        Map<String, Object> jwksMap = Map.of(
                "keys", java.util.List.of(
                        Map.of(
                                "kty", "EC",
                                "crv", "P-256",
                                "x", "test-x",
                                "y", "test-y",
                                "kid", "test-kid",
                                "use", "sig",
                                "alg", "ES256"
                        )
                )
        );

        when(signingKeyService.getJwks()).thenReturn(jwksMap);

        mockMvc.perform(get("/.well-known/jwks.json")
                        .accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andExpect(jsonPath("$.keys").isArray())
                .andExpect(jsonPath("$.keys[0].kid").value("test-kid"))
                .andExpect(jsonPath("$.keys[0].kty").value("EC"))
                .andExpect(jsonPath("$.keys[0].alg").value("ES256"));

        verify(signingKeyService).getJwks();
    }
}
