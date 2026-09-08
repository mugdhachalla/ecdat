package com.ecdat.scenario.auth;

import java.security.KeyPair;
import java.security.Signature;

/**
 * Authentication Token Service for the ECDAT Configuration Mismatch Scenario.
 *
 * This service signs authentication tokens using ECDSA. The deployed
 * service configuration (config/service.conf) separately declares RSA2048
 * as the standard signature algorithm. Source code and configuration
 * intentionally disagree in this scenario.
 */
public class AuthTokenService {

    public byte[] signToken(KeyPair keyPair, byte[] tokenBytes) throws Exception {
        // Source code signs tokens using ECDSA, not RSA.
        Signature signature = Signature.getInstance("SHA256withECDSA");
        signature.initSign(keyPair.getPrivate());
        signature.update(tokenBytes);
        return signature.sign();
    }
}
