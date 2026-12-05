package com.websecscanner.security;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.List;

/** Resolves every address of a host. An interface so tests can fake DNS. */
@FunctionalInterface
public interface HostResolver {

    List<InetAddress> resolve(String host) throws UnknownHostException;
}
