package com.websecscanner.scanner;

import com.websecscanner.security.GuardedHttpClient;
import com.websecscanner.security.TargetGuard;
import com.websecscanner.security.ValidatedTarget;
import org.springframework.stereotype.Component;

/** Creates the per-scan {@link TargetPage}. A bean so tests can replace the network with fixtures. */
@Component
public class TargetPageFactory {

    private final GuardedHttpClient client;
    private final TargetGuard guard;

    public TargetPageFactory(GuardedHttpClient client, TargetGuard guard) {
        this.client = client;
        this.guard = guard;
    }

    public TargetPage create(ValidatedTarget target) {
        return new HttpTargetPage(client, guard, target);
    }
}
