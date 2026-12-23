package com.example.auth.service;

import com.example.auth.config.AuthProperties;
import com.example.auth.domain.Enums;
import com.example.auth.domain.SigningKey;
import com.example.auth.infra.CryptoService;
import com.example.auth.repository.SigningKeyRepository;
import tools.jackson.databind.json.JsonMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class SigningKeyServiceTest {

    @Mock
    private SigningKeyRepository signingKeyRepository;

    @Mock
    private CryptoService cryptoService;

    @Mock
    private AuthProperties authProperties;

    @Mock
    private JsonMapper jsonMapper;

    private Clock clock;
    private SigningKeyService signingKeyService;

    private final Instant fixedInstant = Instant.parse("2026-01-01T00:00:00Z");

    @BeforeEach
    void setUp() {
        clock = Clock.fixed(fixedInstant, ZoneId.of("UTC"));
        signingKeyService = new SigningKeyService(
                signingKeyRepository,
                cryptoService,
                authProperties,
                jsonMapper,
                clock
        );
    }

    @Test
    void initGeneratesNewActiveKeyWhenNoneExists() {
        when(signingKeyRepository.findByStatus(Enums.SigningKeyStatus.ACTIVE)).thenReturn(Optional.empty());
        when(cryptoService.encrypt(any())).thenReturn("encrypted-private-key");

        signingKeyService.init();

        verify(signingKeyRepository, atLeastOnce()).findByStatus(Enums.SigningKeyStatus.ACTIVE);
        verify(signingKeyRepository, atLeastOnce()).save(any(SigningKey.class));
    }

    @Test
    void initDoesNotGenerateKeyWhenActiveExists() {
        SigningKey activeKey = new SigningKey("kid-1", "ES256", "{}", "enc", Enums.SigningKeyStatus.ACTIVE, fixedInstant);
        when(signingKeyRepository.findByStatus(Enums.SigningKeyStatus.ACTIVE)).thenReturn(Optional.of(activeKey));

        signingKeyService.init();

        verify(signingKeyRepository).findByStatus(Enums.SigningKeyStatus.ACTIVE);
        verify(signingKeyRepository, never()).save(any(SigningKey.class));
    }

    @Test
    void generateNewActiveKeyRetiresExistingActiveAndSavesNew() {
        SigningKey currentActive = new SigningKey("kid-old", "ES256", "{}", "enc", Enums.SigningKeyStatus.ACTIVE, fixedInstant.minusSeconds(100));
        when(signingKeyRepository.findByStatus(Enums.SigningKeyStatus.ACTIVE)).thenReturn(Optional.of(currentActive));
        when(cryptoService.encrypt(any())).thenReturn("encrypted-private-key");

        try {
            when(jsonMapper.writeValueAsString(any())).thenReturn("{\"kty\":\"EC\"}");
        } catch (Exception ignored) {}

        signingKeyService.generateNewActiveKey();

        assertEquals(Enums.SigningKeyStatus.RETIRED, currentActive.getStatus());
        assertEquals(fixedInstant, currentActive.getRetiredAt());
        verify(signingKeyRepository).save(currentActive);

        ArgumentCaptor<SigningKey> captor = ArgumentCaptor.forClass(SigningKey.class);
        verify(signingKeyRepository, times(2)).save(captor.capture());

        SigningKey newKey = captor.getAllValues().get(1);
        assertEquals(Enums.SigningKeyStatus.ACTIVE, newKey.getStatus());
        assertEquals("ES256", newKey.getAlgorithm());
        assertEquals(fixedInstant, newKey.getCreatedAt());
    }

    @Test
    void rotateKeysIfNeededRotatesWhenActiveKeyOlderThan30Days() {
        Instant thirtyDaysAgo = fixedInstant.minus(30, ChronoUnit.DAYS);
        SigningKey oldActive = new SigningKey("kid-old", "ES256", "{}", "enc", Enums.SigningKeyStatus.ACTIVE, thirtyDaysAgo);

        when(signingKeyRepository.findByStatus(Enums.SigningKeyStatus.ACTIVE)).thenReturn(Optional.of(oldActive));
        when(cryptoService.encrypt(any())).thenReturn("encrypted-private-key");

        try {
            when(jsonMapper.writeValueAsString(any())).thenReturn("{\"kty\":\"EC\"}");
        } catch (Exception ignored) {}

        signingKeyService.rotateKeysIfNeeded();

        verify(signingKeyRepository).deleteAllByRetiredAtBefore(fixedInstant.minus(7, ChronoUnit.DAYS));
        assertEquals(Enums.SigningKeyStatus.RETIRED, oldActive.getStatus());
    }

    @Test
    void rotateKeysIfNeededDoesNotRotateWhenActiveKeyNewerThan30Days() {
        Instant twentyDaysAgo = fixedInstant.minus(20, ChronoUnit.DAYS);
        SigningKey activeKey = new SigningKey("kid-active", "ES256", "{}", "enc", Enums.SigningKeyStatus.ACTIVE, twentyDaysAgo);

        when(signingKeyRepository.findByStatus(Enums.SigningKeyStatus.ACTIVE)).thenReturn(Optional.of(activeKey));

        signingKeyService.rotateKeysIfNeeded();

        verify(signingKeyRepository).deleteAllByRetiredAtBefore(fixedInstant.minus(7, ChronoUnit.DAYS));
        verify(signingKeyRepository, never()).save(argThat(key -> key.getStatus() == Enums.SigningKeyStatus.ACTIVE && !key.getKid().equals("kid-active")));
    }

    @Test
    void rotateKeysIfNeededGeneratesKeyWhenNoActiveKeyExists() {
        when(signingKeyRepository.findByStatus(Enums.SigningKeyStatus.ACTIVE)).thenReturn(Optional.empty());
        when(cryptoService.encrypt(any())).thenReturn("encrypted-private-key");

        try {
            when(jsonMapper.writeValueAsString(any())).thenReturn("{\"kty\":\"EC\"}");
        } catch (Exception ignored) {}

        signingKeyService.rotateKeysIfNeeded();

        verify(signingKeyRepository).deleteAllByRetiredAtBefore(fixedInstant.minus(7, ChronoUnit.DAYS));
        verify(signingKeyRepository).save(any(SigningKey.class));
    }

    @Test
    void getJwksReturnsValidKeysMap() {
        Instant retiredThreshold = fixedInstant.minus(7, ChronoUnit.DAYS);
        SigningKey key = new SigningKey("kid-1", "ES256", "{\"kid\":\"kid-1\"}", "enc", Enums.SigningKeyStatus.ACTIVE, fixedInstant);

        when(signingKeyRepository.findByStatusOrRetiredAtAfter(eq(Enums.SigningKeyStatus.ACTIVE), eq(retiredThreshold)))
                .thenReturn(List.of(key));
        
        try {
            when(jsonMapper.readValue(eq("{\"kid\":\"kid-1\"}"), eq(Map.class))).thenReturn(Map.of("kid", "kid-1"));
        } catch (Exception ignored) {}

        Map<String, Object> jwks = signingKeyService.getJwks();

        assertNotNull(jwks);
        assertTrue(jwks.containsKey("keys"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> keysList = (List<Map<String, Object>>) jwks.get("keys");
        assertEquals(1, keysList.size());
        assertEquals("kid-1", keysList.get(0).get("kid"));
    }

    @Test
    void getJwksThrowsRuntimeExceptionOnJsonParseFailure() {
        Instant retiredThreshold = fixedInstant.minus(7, ChronoUnit.DAYS);
        SigningKey key = new SigningKey("kid-1", "ES256", "invalid-json", "enc", Enums.SigningKeyStatus.ACTIVE, fixedInstant);

        when(signingKeyRepository.findByStatusOrRetiredAtAfter(eq(Enums.SigningKeyStatus.ACTIVE), eq(retiredThreshold)))
                .thenReturn(List.of(key));
        
        try {
            when(jsonMapper.readValue(eq("invalid-json"), eq(Map.class))).thenThrow(new RuntimeException("JSON error"));
        } catch (Exception ignored) {}

        RuntimeException ex = assertThrows(RuntimeException.class, () -> signingKeyService.getJwks());
        assertEquals("Failed to parse public JWK", ex.getMessage());
    }

    @Test
    void getActiveSigningKeyDelegatesToRepository() {
        SigningKey key = new SigningKey("kid-1", "ES256", "{}", "enc", Enums.SigningKeyStatus.ACTIVE, fixedInstant);
        when(signingKeyRepository.findByStatus(Enums.SigningKeyStatus.ACTIVE)).thenReturn(Optional.of(key));

        Optional<SigningKey> activeOpt = signingKeyService.getActiveSigningKey();

        assertTrue(activeOpt.isPresent());
        assertEquals("kid-1", activeOpt.get().getKid());
        verify(signingKeyRepository).findByStatus(Enums.SigningKeyStatus.ACTIVE);
    }
}
