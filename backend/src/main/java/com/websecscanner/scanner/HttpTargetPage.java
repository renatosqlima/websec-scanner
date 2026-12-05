package com.websecscanner.scanner;

import com.websecscanner.security.GuardedHttpClient;
import com.websecscanner.security.GuardedResponse;
import com.websecscanner.security.TargetGuard;
import com.websecscanner.security.TargetRejectedException;
import com.websecscanner.security.ValidatedTarget;
import java.io.IOException;
import java.util.Optional;

/** {@link TargetPage} backed by the {@link GuardedHttpClient}; each request is made at most once. */
public final class HttpTargetPage implements TargetPage {

    private final GuardedHttpClient client;
    private final TargetGuard guard;
    private final ValidatedTarget target;
    private GuardedResponse main;
    private ScannerException mainError;
    private Optional<GuardedResponse> httpVariant;

    public HttpTargetPage(GuardedHttpClient client, TargetGuard guard, ValidatedTarget target) {
        this.client = client;
        this.guard = guard;
        this.target = target;
    }

    @Override
    public synchronized GuardedResponse main() throws ScannerException {
        if (main == null && mainError == null) {
            try {
                main = client.get(target);
            } catch (IOException | TargetRejectedException e) {
                mainError = new ScannerException("Could not load the target page", e);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new ScannerException("Interrupted", e);
            }
        }
        if (mainError != null) {
            throw mainError;
        }
        return main;
    }

    @Override
    public synchronized Optional<GuardedResponse> httpVariant() {
        if (httpVariant == null) {
            try {
                httpVariant = Optional.of(client.get(guard.validate("http://" + target.host() + "/")));
            } catch (IOException | TargetRejectedException e) {
                httpVariant = Optional.empty();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return Optional.empty();
            }
        }
        return httpVariant;
    }
}
