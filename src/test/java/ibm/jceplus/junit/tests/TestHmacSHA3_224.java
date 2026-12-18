/*
 * Copyright IBM Corp. 2023, 2026
 *
 * This code is free software; you can redistribute it and/or modify it
 * under the terms provided by IBM in the LICENSE file that accompanied
 * this code, including the "Classpath" Exception described therein.
 */

package ibm.jceplus.junit.tests;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.params.Parameter;
import org.junit.jupiter.params.ParameterizedClass;
import org.junit.jupiter.params.provider.MethodSource;

@Tag(Tags.OPENJCEPLUS_NAME)
@Tag(Tags.OPENJCEPLUS_FIPS_NAME)
@Tag(Tags.MULTITHREAD_NAME)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@ParameterizedClass
@MethodSource("ibm.jceplus.junit.tests.TestArguments#getEnabledProviders")
public class TestHmacSHA3_224 extends BaseTestHmacSHA3 {

    @Parameter(0)
    TestProvider provider;

    @BeforeEach
    public void setUp() throws Exception {
        setAndInsertProvider(provider);
        setAlgorithm("HmacSHA3-224");
    }

    @Override
    protected int expectedMacLength() {
        return 28;
    }

    @Override
    protected int[] keyLengths() {
        return new int[] {28, 144, 172};
    }

    @Override
    protected String[] expectedDigests() {
        return new String[] {
                "332cfd59347fdb8e576e77260be4aba2d6dc53117b3bfb52c6d18c04",
                "d8b733bcf66c644a12323d564e24dcf3fc75f231f3b67968359100c7",
                "078695eecc227c636ad31d063a15dd05a7e819a66ec6d8de1e193e59"};
    }
}
