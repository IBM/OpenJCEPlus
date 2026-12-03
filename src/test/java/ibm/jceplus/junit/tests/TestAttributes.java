/*
 * Copyright IBM Corp. 2025, 2026
 *
 * This code is free software; you can redistribute it and/or modify it
 * under the terms provided by IBM in the LICENSE file that accompanied
 * this code, including the "Classpath" Exception described therein.
 */

package ibm.jceplus.junit.tests;

import java.security.Provider;
import java.security.SecureRandom;
import java.security.Security;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.params.Parameter;
import org.junit.jupiter.params.ParameterizedClass;
import org.junit.jupiter.params.provider.MethodSource;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag(Tags.OPENJCEPLUS_NAME)
@Tag(Tags.OPENJCEPLUS_FIPS_NAME)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@ParameterizedClass
@MethodSource("ibm.jceplus.junit.tests.TestArguments#getEnabledProviders")
public class TestAttributes extends BaseTest {

    @Parameter(0)
    TestProvider provider;

    @BeforeEach
    public void setUp() throws Exception {
        setAndInsertProvider(provider);
    }

    @Test
    public void testServices() throws Exception {
        Provider p = Security.getProvider(getProviderName());
        for (Provider.Service s : p.getServices()) {
            if (s.getType().equals("SecureRandom")) {
                testSecureRandom(SecureRandom.getInstance(s.getAlgorithm(), p));
            }
        }
    }

    private static void testSecureRandom(SecureRandom sr) {
        // Check for ThreadSafe Attribute
        String attr = sr.getProvider().getProperty("SecureRandom."
                + sr.getAlgorithm() + " ThreadSafe");

        assertTrue("true".equals(attr), "Not ThreadSafe" + attr);
    }
}
