/*
 * Copyright IBM Corp. 2026
 *
 * This code is free software; you can redistribute it and/or modify it
 * under the terms provided by IBM in the LICENSE file that accompanied
 * this code, including the "Classpath" Exception described therein.
 */

package ibm.jceplus.junit.tests;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.stream.Stream;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

public abstract class BaseTestHmacSHA3 extends BaseTest {

    // NIST vectors: https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values#aMsgAuth
    private static final byte[] NIST_KEY = new byte[172];

    static {
        for (int i = 0; i < NIST_KEY.length; i++) {
            NIST_KEY[i] = (byte) i;
        }
    }

    private static final String[] DATA = {
            "Sample message for keylen<blocklen",
            "Sample message for keylen=blocklen",
            "Sample message for keylen>blocklen"};

    protected abstract int expectedMacLength();

    protected abstract int[] keyLengths();

    protected abstract String[] expectedDigests();

    protected Stream<Arguments> testVectors() {
        return Stream.of(vector(0), vector(1), vector(2));
    }

    private Arguments vector(int i) {
        return Arguments.of(
                "testHmacSHA3_key_" + (i + 1),
                Arrays.copyOf(NIST_KEY, keyLengths()[i]),
                DATA[i].getBytes(StandardCharsets.UTF_8),
                BaseUtils.hexStringToByteArray(expectedDigests()[i]));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("testVectors")
    public void testHmacVector(String label, byte[] key, byte[] data, byte[] expected)
            throws Exception {
        Mac mac = Mac.getInstance(getAlgorithm(), getProviderName());
        mac.init(new SecretKeySpec(key, getAlgorithm()));
        mac.update(data);
        byte[] digest = mac.doFinal();
        assertArrayEquals(expected, digest, "Mac digest did not equal expected");
    }

    @Test
    public void testReuse() throws Exception {
        Object[] v = vector(0).get();
        byte[] key = (byte[]) v[1];
        byte[] data = (byte[]) v[2];
        byte[] expected = (byte[]) v[3];

        Mac mac = Mac.getInstance(getAlgorithm(), getProviderName());
        mac.init(new SecretKeySpec(key, getAlgorithm()));
        mac.update(data);
        assertArrayEquals(expected, mac.doFinal(), "Mac digest did not equal expected");
        mac.update(data);
        assertArrayEquals(expected, mac.doFinal(), "Mac digest did not equal expected");
    }

    @Test
    public void testReset() throws Exception {
        Object[] v = vector(0).get();
        byte[] key = (byte[]) v[1];
        byte[] data = (byte[]) v[2];
        byte[] expected = (byte[]) v[3];

        Mac mac = Mac.getInstance(getAlgorithm(), getProviderName());
        mac.init(new SecretKeySpec(key, getAlgorithm()));
        mac.update(data);
        mac.reset();
        mac.update(data);
        assertArrayEquals(expected, mac.doFinal(), "Mac digest did not equal expected");
    }

    @Test
    public void testMacLength() throws Exception {
        Mac mac = Mac.getInstance(getAlgorithm(), getProviderName());
        assertEquals(expectedMacLength(), mac.getMacLength(), "Unexpected mac length");
    }
}
