package com.rbatisti.trustchain.controller;

import com.rbatisti.trustchain.service.CryptoService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.ResponseEntity;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class CsrControllerTest {

    @Mock
    private CryptoService cryptoService;

    @InjectMocks
    private CsrController csrController;

    @TempDir
    Path tempDir;

    @BeforeEach
    void setUp() {
        ReflectionTestUtils.setField(csrController, "keysOutputDir", tempDir.toString());
        ReflectionTestUtils.setField(csrController, "keystorePassword", "secret");
    }

    @Test
    void shouldReturnHealthStatus() {
        ResponseEntity<String> response = csrController.health();
        assertEquals(200, response.getStatusCodeValue());
        assertEquals("UP", response.getBody());
    }

    @Test
    void shouldReturnCsrPem() {
        String fakePem = "FAKE_PEM_CONTENT";
        when(cryptoService.getCsrPem()).thenReturn(fakePem);

        ResponseEntity<String> response = csrController.getCsr();

        assertEquals(200, response.getStatusCodeValue());
        assertEquals(fakePem, response.getBody());
    }
}