package com.websecscanner.scanner.access;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import tools.jackson.databind.json.JsonMapper;

/**
 * Seals test-account credentials into the queue message with AES-256-GCM. The broker only ever holds
 * ciphertext; the key ({@code SCAN_CREDENTIALS_KEY}, 32 random bytes in base64) is shared by the api
 * and the worker. The scan id is the associated data, so a sealed blob only opens for its own scan,
 * and the payload carries an expiry: credentials of a scan that waited too long are refused.
 */
@Component
public class CredentialsSealer {

    public static final class SealException extends Exception {
        SealException(String message) {
            super(message);
        }
    }

    private record Payload(Instant expiresAt, ScanCredentials credentials) {
    }

    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final SecureRandom RANDOM = new SecureRandom();

    private final SecretKeySpec key;
    private final Duration ttl;
    private final Clock clock;

    public CredentialsSealer(@Value("${scanner.credentials.key:}") String base64Key,
            @Value("${scanner.credentials.ttl:2h}") Duration ttl, Clock clock) {
        this.key = parse(base64Key);
        this.ttl = ttl;
        this.clock = clock;
    }

    private static SecretKeySpec parse(String base64Key) {
        if (base64Key == null || base64Key.isBlank()) {
            return null;
        }
        byte[] bytes = Base64.getDecoder().decode(base64Key.trim());
        if (bytes.length != 32) {
            throw new IllegalStateException("SCAN_CREDENTIALS_KEY must be 32 bytes in base64 (openssl rand -base64 32)");
        }
        return new SecretKeySpec(bytes, "AES");
    }

    /** False without a key: authenticated scans are then refused by the api. */
    public boolean configured() {
        return key != null;
    }

    public String seal(UUID scanId, ScanCredentials credentials) {
        if (key == null) {
            throw new IllegalStateException("No SCAN_CREDENTIALS_KEY");
        }
        try {
            byte[] plain = JSON.writeValueAsBytes(new Payload(clock.instant().plus(ttl), credentials));
            byte[] iv = new byte[IV_BYTES];
            RANDOM.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(scanId.toString().getBytes(StandardCharsets.UTF_8));
            byte[] sealed = cipher.doFinal(plain);
            java.util.Arrays.fill(plain, (byte) 0);
            return Base64.getEncoder().encodeToString(ByteBuffer.allocate(IV_BYTES + sealed.length).put(iv).put(sealed).array());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not seal credentials", e);
        }
    }

    /** The credentials, or a pt-BR reason that can be shown to the user. */
    public ScanCredentials open(UUID scanId, String sealed) throws SealException {
        if (key == null) {
            throw new SealException("O worker não tem a chave para abrir as credenciais (SCAN_CREDENTIALS_KEY).");
        }
        Payload payload;
        try {
            byte[] all = Base64.getDecoder().decode(sealed);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, all, 0, IV_BYTES));
            cipher.updateAAD(scanId.toString().getBytes(StandardCharsets.UTF_8));
            byte[] plain = cipher.doFinal(all, IV_BYTES, all.length - IV_BYTES);
            payload = JSON.readValue(plain, Payload.class);
            java.util.Arrays.fill(plain, (byte) 0);
        } catch (GeneralSecurityException | IllegalArgumentException | tools.jackson.core.JacksonException e) {
            throw new SealException("Não foi possível abrir as credenciais do scan.");
        }
        if (clock.instant().isAfter(payload.expiresAt())) {
            throw new SealException("As credenciais expiraram antes de o scan começar. Rode o scan autenticado de novo.");
        }
        return payload.credentials();
    }
}
