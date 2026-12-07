package com.websecscanner.target;

import com.websecscanner.scan.ScanType;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.media.Schema.RequiredMode;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.UUID;

public final class TargetDtos {

    private TargetDtos() {
    }

    /** @param host domain or URL; only the exact host is kept */
    public record CreateTargetRequest(
            @NotBlank(message = "{validation.host.required}") @Size(max = 2048, message = "{validation.host.tooLong}") String host) {
    }

    public record VerifyTargetRequest(@NotNull(message = "{validation.method.required}") VerificationMethod method) {
    }

    /** What to publish to prove ownership. */
    public record VerificationInstructions(
            @Schema(requiredMode = RequiredMode.REQUIRED) String dnsName,
            @Schema(requiredMode = RequiredMode.REQUIRED) String dnsValue,
            @Schema(requiredMode = RequiredMode.REQUIRED) String fileUrl,
            @Schema(requiredMode = RequiredMode.REQUIRED) String fileContent) {

        static VerificationInstructions of(Target t) {
            return new VerificationInstructions(
                    DomainVerifier.DNS_PREFIX + t.getHost(),
                    DomainVerifier.DNS_VALUE_PREFIX + t.getVerificationToken(),
                    "https://" + t.getHost() + DomainVerifier.FILE_PATH,
                    t.getVerificationToken());
        }
    }

    public record TargetResponse(
            @Schema(requiredMode = RequiredMode.REQUIRED) UUID id,
            @Schema(requiredMode = RequiredMode.REQUIRED) String host,
            @Schema(requiredMode = RequiredMode.REQUIRED) boolean verified,
            VerificationMethod verificationMethod,
            Instant verifiedAt,
            @Schema(requiredMode = RequiredMode.REQUIRED) Instant createdAt,
            @Schema(requiredMode = RequiredMode.REQUIRED) VerificationInstructions instructions,
            @Schema(description = "Tipo do scan semanal; nulo com o monitoramento desligado") ScanType monitorType,
            @Schema(description = "Quando roda o próximo scan do monitoramento") Instant nextScanAt) {

        static TargetResponse from(Target t) {
            return new TargetResponse(t.getId(), t.getHost(), t.isVerified(), t.getVerificationMethod(),
                    t.getVerifiedAt(), t.getCreatedAt(), VerificationInstructions.of(t), t.getMonitorType(),
                    t.getNextScanAt());
        }
    }

    /** @param type scan type of the weekly monitoring; null turns monitoring off */
    public record MonitoringRequest(ScanType type) {
    }
}
