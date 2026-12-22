/*
 * Copyright IBM Corp. 2023, 2026
 *
 * This code is free software; you can redistribute it and/or modify it
 * under the terms provided by IBM in the LICENSE file that accompanied
 * this code, including the "Classpath" Exception described therein.
 */

package com.ibm.crypto.plus.provider.base;

import com.ibm.crypto.plus.provider.OpenJCEPlusProvider;
import com.ibm.crypto.plus.provider.PrimitiveWrapper;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.StringReader;
import java.util.Arrays;
import java.util.Optional;
import javax.crypto.BadPaddingException;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.ShortBufferException;

public final class SymmetricCipher {

    private OpenJCEPlusProvider provider;
    private NativeInterface nativeInterface;
    private final long ockCipherId;
    private boolean isInitialized = false;
    private boolean encrypting = true;
    private Padding padding = null;
    private int bufferedCount = 0;
    private int blockSize = 0;
    private int keyLength = 0;
    private int ivLength = 0;
    private boolean needsReinit = false;
    private final PrimitiveWrapper.ByteArray reinitKey = new PrimitiveWrapper.ByteArray(null);
    private final PrimitiveWrapper.ByteArray reinitIV = new PrimitiveWrapper.ByteArray(null);
    private final PrimitiveWrapper.ByteArray reinitIVAndKey = new PrimitiveWrapper.ByteArray(null);
    // CBC Upgrade variables
    private int mode; // Mode used by z_kmc
    private static final int PARAM_CAP = 128; // Capacity of the FastJNIBUffer
    private static final int PARAM_TAIL_MAX = 16 + 32; // Max IV + AES key bytes at the buffer end
    private long paramPointer; // Pointer to memory that has the parameters/state keeping used by z_kmc
    private static long hardwareFunctionPtr = 0;
    private final boolean use_z_fast_command;
    private static Optional<Boolean> hardwareEnabled = Optional.empty();
    private static final String badIdMsg = "Cipher Identifier is not valid";
    /* private final static String debPrefix = "SymCipher"; Adding Debug causes test cases to fail */
    int paramOffset;
    FastJNIBuffer parametersBuffer = null;
    // GSKit code adds 16 to the input buffer length for every Update  and provide a
    // 16  byte buffer for the Final which has no input data.
    private final int OCK_ENCRYPTION_RESIDUE = 16;
    //final String debPrefix = "SymmetricCipher";


    public static SymmetricCipher getInstanceChaCha20(Padding padding, OpenJCEPlusProvider provider)
            throws NativeException {
        String algName = "chacha20";
        return getInstance(algName, padding, provider, "ChaCha20");
    }

    public static SymmetricCipher getInstanceChaCha20Poly1305(
            Padding padding, OpenJCEPlusProvider provider) throws NativeException {
        String algName = "chacha20-poly1305";
        return getInstance(algName, padding, provider, "ChaCha20-Poly1305");
    }

    public static SymmetricCipher getInstanceAES(String mode,
            Padding padding, int numKeyBytes, OpenJCEPlusProvider provider, String configAlgName) throws NativeException {
        String algName = "AES-" + Integer.toString(numKeyBytes * 8) + "-" + mode.toUpperCase();
        return getInstance(algName, padding, provider, configAlgName);
    }

    public static SymmetricCipher getInstanceDESede(String mode,
            Padding padding, OpenJCEPlusProvider provider, String configAlgName) throws NativeException {
        String modeUpperCase = mode.toUpperCase();
        String algName = modeUpperCase.equals("ECB") ? "DES-EDE3" : "DES-EDE3-" + modeUpperCase;
        return getInstance(algName, padding, provider, configAlgName);
    }

    public static SymmetricCipher getInstanceRC2(String mode,
            Padding padding, int keysize, OpenJCEPlusProvider provider, String configAlgName) throws NativeException {
        String modeUpperCase = mode.toUpperCase();
        String algName;
        if (keysize == 16)
            algName = modeUpperCase.equals("ECB") ? "RC2" : "RC2-" + modeUpperCase;
        else
            algName = modeUpperCase.equals("ECB") ? "RC2" : "RC2-40-" + modeUpperCase;
        return getInstance(algName, padding, provider, configAlgName);
    }

    public static SymmetricCipher getInstanceRC4(int keysize,
            OpenJCEPlusProvider provider, String configAlgName) throws NativeException {
        String algName = keysize == 16 ? "RC4" : "RC4-40";
        return getInstance(algName, Padding.NoPadding, provider, configAlgName);
    }

    private static SymmetricCipher getInstance(String cipherName,
            Padding padding, OpenJCEPlusProvider provider, String configAlgName) throws NativeException {
        //final String methodName = "getInstance";
        if (cipherName == null || cipherName.isEmpty()) {
            throw new IllegalArgumentException("cipherName is null/empty");
        }

        if (padding == null) {
            throw new IllegalArgumentException("padding is null");
        }

        if (provider == null) {
            throw new IllegalArgumentException("provider is null");
        }
        //OCKDebug.Msg(debPrefix, methodName, "cipherName :" + cipherName);

        return new SymmetricCipher(cipherName, padding, provider, configAlgName);
    }

    static void throwNativeException(int errorCode) throws BadPaddingException, NativeException {
        switch (errorCode) {
            case -1:
                throw new NativeException("ICC_EVP_EncryptUpdate failed!");
            case -2:
                throw new NativeException("ICC_EVP_EncryptFinal failed!");
            case -3:
                throw new NativeException("ICC_EVP_DecryptUpdate failed!");
            case -4:
                throw new NativeException("ICC_EVP_DecryptFinal failed!");
            case -5:
                throw new BadPaddingException("Unexpected padding");
            default:
                throw new NativeException("Unknow Error Code");
        }
    }

    private SymmetricCipher(String cipherName, Padding padding, OpenJCEPlusProvider provider, String configAlgName)
            throws NativeException {
        // Check whether used algorithm is CBC and whether hardware supports
        this.provider = provider;
        this.nativeInterface = NativeCryptoSelector.selectBackend(provider, "Cipher", configAlgName);
        boolean isHardwareSupport = false;
        // The OS_Helper functions are not NIST certified, thus they can't be used in FIPS mode.
        if (!this.provider.isFIPS()) {
            if (hardwareEnabled.isPresent())
                isHardwareSupport = hardwareEnabled.get();
            else {
                hardwareFunctionPtr = checkHardwareSupport(nativeInterface);
                isHardwareSupport = (hardwareFunctionPtr == 1) ? true : false;
                hardwareEnabled = Optional.of(isHardwareSupport);
            }
        }

        use_z_fast_command = cipherName != null && cipherName.length() >= 3
                && "AES".equals(cipherName.substring(0, 3))
                && "CBC".equals(cipherName.substring(cipherName.length() - 3)) && isHardwareSupport;

        this.padding = padding;
        if (!use_z_fast_command) {
            this.ockCipherId = this.nativeInterface.CIPHER_create(cipherName);
        } else {
            this.ockCipherId = 0L;
        }

        this.provider.registerCleanable(this, cleanOCKResources(use_z_fast_command, ockCipherId,
                reinitKey, reinitIV, reinitIVAndKey, this.nativeInterface));
    }

    public synchronized void initCipherEncrypt(byte[] key, byte[] iv) throws NativeException {
        initCipher(true, key, iv);
    }

    public synchronized void initCipherDecrypt(byte[] key, byte[] iv) throws NativeException {
        initCipher(false, key, iv);
    }

    private void initCipher(boolean isEncrypt, byte[] key, byte[] iv) throws NativeException {
        this.isInitialized = false;
        if ((key == null) || (key.length == 0)) {
            throw new IllegalArgumentException("key is null/empty");
        }
        if ((iv != null) && (iv.length < getIVLength())) {
            throw new IllegalArgumentException("IV is the wrong size");
        }

        if (!use_z_fast_command) {
            if (key.length < getKeyLength()) {
                throw new IllegalArgumentException("key is the wrong size");
            }
            if (ockCipherId == 0L) {
                throw new NativeException(badIdMsg);
            }
            this.nativeInterface.CIPHER_init(ockCipherId, isEncrypt ? 1 : 0,
                    padding.getId(), key, iv);
        } else {
            if ((iv == null) || (iv.length != 16)) {
                throw new IllegalArgumentException("IV is the wrong size");
            }
            if ((key.length != 16) && (key.length != 24) && (key.length != 32)) {
                throw new IllegalArgumentException("key is the wrong size");
            }
            if (parametersBuffer == null) {
                FastJNIBuffer buffer = FastJNIBuffer.create(PARAM_CAP);
                if (buffer.pointer() == 0L) {
                    throw new NativeException("Failed to allocate native parameter buffer");
                }
                this.provider.registerCleanable(buffer,
                        buffer.clearAction(PARAM_CAP - PARAM_TAIL_MAX, PARAM_TAIL_MAX));
                parametersBuffer = buffer;
            }
        }

        this.encrypting = isEncrypt ? true : false;
        this.bufferedCount = 0;
        this.needsReinit = false;
        if (key != reinitKey.getValue()) {
            if (reinitKey.getValue() != null) {
                Arrays.fill(reinitKey.getValue(), (byte) 0x00);
            }
            reinitKey.setValue(key.clone());
        }
        if (iv != reinitIV.getValue()) {
            if (reinitIV.getValue() != null) {
                Arrays.fill(reinitIV.getValue(), (byte) 0x00);
            }
            reinitIV.setValue((iv == null) ? null : iv.clone());
        }

        // Create cached version
        if (reinitIVAndKey.getValue() != null) {
            Arrays.fill(reinitIVAndKey.getValue(), (byte) 0x00);
        }
        byte[] cachedIV = reinitIV.getValue();
        byte[] cachedKey = reinitKey.getValue();
        if (cachedIV != null && cachedKey != null) {
            byte[] ivAndKey = new byte[cachedIV.length + cachedKey.length];
            System.arraycopy(cachedIV, 0, ivAndKey, 0, cachedIV.length);
            System.arraycopy(cachedKey, 0, ivAndKey, cachedIV.length, cachedKey.length);
            reinitIVAndKey.setValue(ivAndKey);
        } else {
            reinitIVAndKey.setValue(null);
        }

        if (use_z_fast_command) {
            // Calculating pointers/offsets
            paramOffset = PARAM_CAP - iv.length - key.length;
            paramPointer = parametersBuffer.pointer() + paramOffset;

            parametersBuffer.clear(PARAM_CAP - PARAM_TAIL_MAX, PARAM_TAIL_MAX);

            // Adding iv and key to params buffer
            parametersBuffer.put(paramOffset, iv, 0, iv.length);
            parametersBuffer.put(paramOffset + iv.length, key, 0, key.length);

            // Determine mode
            mode = (isEncrypt) ? 0 : 128;
            blockSize = 16;
            switch (key.length) {
                case 16:
                    mode += 18;
                    break;
                case 24:
                    mode += 19;
                    break;
                case 32:
                    mode += 20;
                    break;
                default:
                    throw new IllegalArgumentException("key is the wrong size");
            }
        }
        this.isInitialized = true;
    }

    // public synchronized void clean() throws NativeException {
    // NativeInterface.CIPHER_clean(ockContext.getId(), ockCipherId);
    // this.bufferedCount = 0;
    // }
    public int getOutputSize(int inputLen) throws NativeException {
        return getOutputSize(inputLen, true);
    }

    public synchronized int getOutputSize(int inputLen, boolean isFinal) throws NativeException {
        //final String methodName = "getOutputSize";
        if (inputLen < 0) {
            return 0;
        }
        //OCKDebug.Msg (debPrefix, methodName, "inputLen=" + inputLen + " isFinal=" + isFinal + "encrypting=" + encrypting );
        int totalLen = this.bufferedCount + inputLen;
        int blockSize = getBlockSize();
        //OCKDebug.Msg (debPrefix, methodName, "totalLen=" + totalLen + " blockSize=" + blockSize);
        if (padding.isPadding(Padding.PADDING_NONE)) {
            return totalLen;
        }

        if (!encrypting) {
            return totalLen;
        }
        int retLen = 0;
        int remainderBytes = totalLen % blockSize;
        if (isFinal) {
            retLen = totalLen + (blockSize - remainderBytes);
        } else {
            retLen = totalLen;
        }

        //OCKDebug.Msg (debPrefix, methodName, "retLen = " + retLen);
        return retLen;
    }

    /**
     * OCKC always oversizes the buffer by 16 bytes (i.e. 128 bits).
     *
     * This buffer is larger than what end user application will provide typically as a
     * buffer. This method calculates the amount of space that is needed by OCKC in order
     * to perform its operations.
     *
     * @param inputLen the length of the input buffer used to calulate the necessary
     * buffer size needed for the OCKC library.
     * @return the necessary buffer size needed by OCK.
     */
    private synchronized int getOutputSizeForOCK(int inputLen) throws NativeException {
        //final String methodName = "getOutputSize";
        if (inputLen < 0) {
            throw new NativeException("Input length not expected to be < 0");
        }
        //OCKDebug.Msg (debPrefix, methodName, "inputLen=" + inputLen + " isFinal=" + isFinal + "encrypting=" + encrypting );
        int totalLen = this.bufferedCount + inputLen;
        int blockSize = getBlockSize();
        //OCKDebug.Msg (debPrefix, methodName, "totalLen=" + totalLen + " blockSize=" + blockSize);

        int remainderBytes = totalLen % blockSize;

        int retLen = totalLen + (blockSize - remainderBytes) + OCK_ENCRYPTION_RESIDUE;

        // OCKDebug.Msg (debPrefix, methodName, "retLen = " + retLen);
        return retLen;
    }

    public synchronized int getBlockSize() throws NativeException {
        if (blockSize == 0) {
            if (!use_z_fast_command) {
                if (ockCipherId == 0L)
                    throw new NativeException(badIdMsg);
                blockSize = this.nativeInterface.CIPHER_getBlockSize(ockCipherId);
            } else {
                blockSize = 16;
            }
        }
        return blockSize;
    }

    public synchronized int getKeyLength() throws NativeException {
        if (keyLength == 0) {
            if (!use_z_fast_command) {
                if (ockCipherId == 0L) {
                    throw new NativeException(badIdMsg);
                }
                keyLength = this.nativeInterface.CIPHER_getKeyLength(ockCipherId);
            } else {
                keyLength = 16;
            }
        }
        return keyLength;
    }

    public synchronized int getIVLength() throws NativeException {
        if (ivLength == 0 && !use_z_fast_command) {
            if (ockCipherId == 0L)
                throw new NativeException(badIdMsg);
            ivLength = this.nativeInterface.CIPHER_getIVLength(ockCipherId);
        }
        return ivLength;
    }

    // public synchronized int getOID() {
    // return NativeInterface.CIPHER_getOID(ockContext.getId(), ockCipherId);
    // }

    public synchronized int update(byte[] input, int inputOffset, int inputLen, byte[] output,
            int outputOffset)
            throws IllegalStateException, ShortBufferException, BadPaddingException, NativeException {
        //final String methodName = "update";
        int outLen = 0;
        //        OCKDebug.Msg (debPrefix, methodName, "input.length=" + input.length +
        //                " inputoffset=" + inputOffset + " inputLen=" + inputLen +
        //                " output.length=" + output.length  + " outputOffset="  + outputOffset);

        if (!this.isInitialized) {
            throw new IllegalStateException("Cipher not initialized");
        }

        if (inputLen == 0) {
            return outLen;
        }

        if (input == null || inputLen < 0 || inputOffset < 0
                || inputLen > input.length - inputOffset) {
            throw new IllegalArgumentException("Input range is invalid");
        }

        if (output == null || outputOffset < 0 || (outputOffset > output.length)) {
            throw new IllegalArgumentException("Output range is invalid");
        }

        int len = getOutputSize(inputLen, false);
        if ((output.length - outputOffset) < len) {
            throw new ShortBufferException(
                    "Output buffer must be (at least) " + len + " bytes long");
        }

        // Check if any part of the potential output overlaps the input area.  If so, then make a copy of a the input area
        // to work with so that the method is copy-safe.  A copy will be made if the input and output point to the same
        // array and if one of the following conditions is fulfilled:
        //
        //    1. If inputOffset == outputOffset
        //    2. If (inputOffset < outputOffset) and (outputOffset < (inputOffset + inputLen))
        //    3. If (inputOffset > outputOffset) and (inputOffset < (outputOffset + engineGetOutputSize(inputLen)))
        //
        byte[] copyOfInput = null;
        if (input == output) {
            if ((inputOffset == outputOffset)
                    || ((inputOffset < outputOffset) && (outputOffset < (inputOffset + inputLen)))
                    || ((inputOffset > outputOffset) && (inputOffset < (outputOffset + len)))) {
                copyOfInput = new byte[inputLen];
                System.arraycopy(input, inputOffset, copyOfInput, 0, inputLen);
                input = copyOfInput;
                inputOffset = 0;
            }
        }

        byte[] tmpBuf = new byte[getOutputSizeForOCK(inputLen)];
        try {
            //OCKDebug.Msg (debPrefix, methodName, "ockCipherId :" + ockCipherId + " inputOffset :" + inputOffset + " inputLen :" + inputLen + "encrypting :" + encrypting);
            if (ockCipherId == 0L) {
                throw new NativeException(badIdMsg);
            }
            if (encrypting) {
                outLen = this.nativeInterface.CIPHER_encryptUpdate(ockCipherId,
                        input, inputOffset, inputLen, tmpBuf, 0, needsReinit);
            } else {
                outLen = this.nativeInterface.CIPHER_decryptUpdate(ockCipherId,
                        input, inputOffset, inputLen, tmpBuf, 0, needsReinit);
            }
            if (outLen < 0) {
                throwNativeException(outLen);
            }
            if (outLen > (output.length - outputOffset)) {
                throw new ShortBufferException(
                        "Output buffer must be (at least) " + outLen + " bytes long");
            }

            System.arraycopy(tmpBuf, 0, output, outputOffset, outLen);
            needsReinit = false;
        } finally {
            if ((copyOfInput != null) && encrypting) {
                Arrays.fill(copyOfInput, (byte) 0x00);
            }
        }

        this.bufferedCount += inputLen - outLen;
        //OCKDebug.Msg(debPrefix, methodName, "outLen=" + outLen);
        return outLen;
    }

    public synchronized int z_update(byte[] input, int inputOffset, int inputLen, byte[] output,
            int outputOffset) throws IllegalStateException, ShortBufferException,
            IllegalBlockSizeException, NativeException {
        int outLen = 0;

        if (!isInitialized) {
            throw new IllegalStateException("Cipher not initialized");
        }
        if (!use_z_fast_command || parametersBuffer == null || paramPointer == 0L) {
            throw new IllegalStateException("Hardware acceleration is not available");
        }
        if (inputLen == 0) {
            return 0;
        }

        z_checkRange(input, inputOffset, inputLen, output, outputOffset);

        if (needsReinit) {
            // Resetting iv and key to params buffer
            byte[] cachedIVAndKey = reinitIVAndKey.getValue();
            if (cachedIVAndKey != null)
                parametersBuffer.put(paramOffset, cachedIVAndKey, 0, cachedIVAndKey.length);
            else {
                byte[] cachedIV = reinitIV.getValue();
                byte[] cachedKey = reinitKey.getValue();
                parametersBuffer.put(paramOffset, cachedIV, 0, cachedIV.length);
                parametersBuffer.put(paramOffset + cachedIV.length, cachedKey, 0,
                        cachedKey.length);
            }
            needsReinit = false;
        }

        byte[] copyOfInput = z_copyInputIfOverlapping(input, inputOffset, inputLen, output,
                outputOffset);
        if (copyOfInput != null) {
            input = copyOfInput;
            inputOffset = 0;
        }

        try {
            outLen = this.nativeInterface.z_kmc_native(input, inputOffset, output, outputOffset,
                    paramPointer, inputLen, mode);
        } finally {
            if (copyOfInput != null) {
                Arrays.fill(copyOfInput, (byte) 0x00);
            }
        }
        if (outLen < 0) {
            throw new NativeException("z_kmc failed, return code " + outLen);
        }
        return outLen;
    }

    public synchronized int doFinal(byte[] input, int inputOffset, int inputLen, byte[] output,
            int outputOffset) throws IllegalStateException, ShortBufferException,
            IllegalBlockSizeException, BadPaddingException, NativeException {
        //final String methodName = "doFinal";

        int outLen = 0;

        if (!this.isInitialized) {
            throw new IllegalStateException("Cipher not initialized");
        }

        if (inputLen != 0) {
            if (input == null || inputLen < 0 || inputOffset < 0
                    || inputLen > input.length - inputOffset) {
                throw new IllegalArgumentException("Input range is invalid");
            }
        }

        if ((output == null) || (outputOffset < 0) || (outputOffset > output.length)) {
            throw new IllegalArgumentException("Output range is invalid");
        }

        // If we are decrypting or if we are encrypting with NoPadding, then
        // total input must be a multiple of the block size.
        //
        if (!this.encrypting || (this.padding.isPadding(Padding.PADDING_NONE))) {
            if ((inputLen + bufferedCount) % getBlockSize() != 0) {
                throw new IllegalBlockSizeException(
                        "Message must be a multiple of the block size without padding");
            }
        }

        int len = getOutputSize(inputLen);

        //Determine if there is anything to do. If the input i nothing and there is nothing to process
        //The skip doing anything and just return with a length of zero and reset stuff for reuse.
        if (len == 0) {

            // All buffered data has been processed. Reset buffered count for future
            // operations
            //
            this.bufferedCount = 0;

            // Need to reset the object such that it can be re-used.
            //
            this.needsReinit = true;
            //OCKDebug.Msg (debPrefix, methodName, "outLen=" + outLen);
            return len;
        }

        if ((output.length - outputOffset) < len) {
            throw new ShortBufferException(
                    "Output buffer must be (at least) " + len + " bytes long");
        }

        // Check if any part of the potential output overlaps the input area.  If so, then make a copy of a the input area
        // to work with so that the method is copy-safe.  A copy will be made if the input and output point to the same
        // array and if one of the following conditions is fulfilled:
        //
        //    1. If inputOffset == outputOffset
        //    2. If (inputOffset < outputOffset) and (outputOffset < (inputOffset + inputLen))
        //    3. If (inputOffset > outputOffset) and (inputOffset < (outputOffset + engineGetOutputSize(inputLen)))
        //
        byte[] copyOfInput = null;
        if (input == output) {
            if ((inputOffset == outputOffset)
                    || ((inputOffset < outputOffset) && (outputOffset < (inputOffset + inputLen)))
                    || ((inputOffset > outputOffset) && (inputOffset < (outputOffset + len)))) {
                copyOfInput = new byte[inputLen];
                System.arraycopy(input, inputOffset, copyOfInput, 0, inputLen);
                input = copyOfInput;
                inputOffset = 0;
            }
        }
        // Customer provided buffer may be smaller than what OCK requires.
        byte[] tmpBuf = new byte[getOutputSizeForOCK(inputLen)];

        try {
            //OCKDebug.Msg (debPrefix, methodName, "ockCipherId :" + ockCipherId + " inputOffset :" + inputOffset + " inputLen :" + inputLen + "encrypting :" + encrypting);
            //OCKDebug.Msg(debPrefix, methodName, "input bytes :", input);
            if (ockCipherId == 0L) {
                throw new NativeException(badIdMsg);
            }
            if (encrypting) {
                outLen = this.nativeInterface.CIPHER_encryptFinal(ockCipherId, input,
                        inputOffset, inputLen, tmpBuf, 0, needsReinit);
            } else {
                outLen = this.nativeInterface.CIPHER_decryptFinal(ockCipherId, input,
                        inputOffset, inputLen, tmpBuf, 0, needsReinit);
            }
            if (outLen < 0) {
                throwNativeException(outLen);
            }
            if (outLen > (output.length - outputOffset)) {
                throw new ShortBufferException(
                        "Output buffer must be (at least) " + outLen + " bytes long");
            }
            System.arraycopy(tmpBuf, 0, output, outputOffset, outLen);
        } catch (NativeException e) {
            throw e;
        } finally {
            if ((copyOfInput != null) && encrypting) {
                Arrays.fill(copyOfInput, (byte) 0x00);
            }
            Arrays.fill(tmpBuf, (byte) 0x00);

            // All buffered data has been processed. Reset buffered count for future
            // operations
            //
            this.bufferedCount = 0;

            // Need to reset the object such that it can be re-used.
            //
            this.needsReinit = true;
        }

        //OCKDebug.Msg (debPrefix, methodName, "outLen=" + outLen);
        return outLen;
    }

    public synchronized int z_doFinal(byte[] input, int inputOffset, int inputLen, byte[] output,
            int outputOffset) throws IllegalStateException, ShortBufferException,
            IllegalBlockSizeException, BadPaddingException, NativeException {

        int outLen = 0;

        if (!isInitialized) {
            throw new IllegalStateException("Cipher not initialized");
        }
        if (!use_z_fast_command || parametersBuffer == null || paramPointer == 0L) {
            throw new IllegalStateException("Hardware acceleration is not available");
        }
        if (inputLen == 0) {
            this.needsReinit = true;
            return 0;
        }

        z_checkRange(input, inputOffset, inputLen, output, outputOffset);

        if (needsReinit) {
            // Resetting iv and key to params buffer
            byte[] cachedIVAndKey = reinitIVAndKey.getValue();
            if (cachedIVAndKey != null)
                parametersBuffer.put(paramOffset, cachedIVAndKey, 0, cachedIVAndKey.length);
            else {
                byte[] cachedIV = reinitIV.getValue();
                byte[] cachedKey = reinitKey.getValue();
                parametersBuffer.put(paramOffset, cachedIV, 0, cachedIV.length);
                parametersBuffer.put(paramOffset + cachedIV.length, cachedKey, 0,
                        cachedKey.length);
            }
            needsReinit = false;
        }

        byte[] copyOfInput = z_copyInputIfOverlapping(input, inputOffset, inputLen, output,
                outputOffset);
        if (copyOfInput != null) {
            input = copyOfInput;
            inputOffset = 0;
        }

        try {
            outLen = this.nativeInterface.z_kmc_native(input, inputOffset, output, outputOffset,
                    paramPointer, inputLen, mode);
        } finally {
            if (copyOfInput != null) {
                Arrays.fill(copyOfInput, (byte) 0x00);
            }
            this.needsReinit = true;
        }

        if (outLen < 0) {
            throw new NativeException("z_kmc failed, return code " + outLen);
        }
        //OCKDebug.Msg (debPrefix, methodName, "outLen=" + outLen);
        return outLen;
    }

    private static byte[] z_copyInputIfOverlapping(byte[] input, int inputOffset, int inputLen,
            byte[] output, int outputOffset) {
        if ((input != output)
                || (inputOffset == outputOffset)
                || ((inputOffset < outputOffset) && ((outputOffset - inputOffset) >= inputLen))
                || ((inputOffset > outputOffset) && ((inputOffset - outputOffset) >= inputLen))) {
            return null;
        }
        byte[] copy = new byte[inputLen];
        System.arraycopy(input, inputOffset, copy, 0, inputLen);
        return copy;
    }

    private static void z_checkRange(byte[] input, int inputOffset, int inputLen,
            byte[] output, int outputOffset) throws ShortBufferException,
            IllegalBlockSizeException {
        if (input == null || inputLen < 0 || inputOffset < 0
                || inputLen > input.length - inputOffset) {
            throw new IllegalArgumentException("Input range is invalid");
        }
        if (output == null || outputOffset < 0 || outputOffset > output.length) {
            throw new IllegalArgumentException("Output range is invalid");
        }
        if (inputLen % 16 != 0) {
            throw new IllegalBlockSizeException("Input length must be a multiple of the block size");
        }
        if (inputLen > output.length - outputOffset) {
            throw new ShortBufferException(
                    "Output buffer must be (at least) " + inputLen + " bytes long");
        }
    }

    /* At some point we may enhance this function to do other validations */
    protected static boolean validId(long id) {
        //final String methodName = "validId";
        //OCKDebug.Msg (debPrefix, methodName, "id :" + id);
        return (id != 0L);
    }

    private static long checkHardwareSupport(NativeInterface nativeInterface) {
        return nativeInterface.checkHardwareSupport();
    }

    public boolean getHardwareSupportStatus() {
        return use_z_fast_command;
    }

    public void resetParams() {
        this.needsReinit = true;
    }

    public static String hexToAscii(byte[] b) {
        char[] hexDigits = "0123456789abcdef".toCharArray();
        if (b == null) {
            return "(null)";
        }
        StringBuffer sb = new StringBuffer(b.length * 3);
        for (int i = 0; i < b.length; i++) {
            int k = b[i] & 0xff;
            if (i != 0) {
                sb.append(':');
            }
            sb.append(hexDigits[k >>> 4]);
            sb.append(hexDigits[k & 0xf]);
        }
        return sb.toString();
    }

    public static byte[] asciiToHex(String s) {
        try {
            int n = s.length();
            ByteArrayOutputStream out = null;
            if (s.contains(":")) {
                out = new ByteArrayOutputStream(n / 3);
            } else {
                out = new ByteArrayOutputStream(n / 2);
            }

            StringReader r = new StringReader(s);
            while (true) {
                int b1 = nextNibble(r);
                if (b1 < 0) {
                    break;
                }
                int b2 = nextNibble(r);
                if (b2 < 0) {
                    break;
                }
                int b = (b1 << 4) | b2;
                out.write(b);
            }
            return out.toByteArray();
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    public static int nextNibble(StringReader r) throws IOException {
        while (true) {
            int ch = r.read();
            if (ch == -1) {
                return -1;
            } else if ((ch >= '0') && (ch <= '9')) {
                return ch - '0';
            } else if ((ch >= 'a') && (ch <= 'f')) {
                return ch - 'a' + 10;
            } else if ((ch >= 'A') && (ch <= 'F')) {
                return ch - 'A' + 10;
            }
        }
    }

    private static Runnable cleanOCKResources(boolean use_z_fast_command, long ockCipherId,
            PrimitiveWrapper.ByteArray reinitKey, PrimitiveWrapper.ByteArray reinitIV,
            PrimitiveWrapper.ByteArray reinitIVAndKey, NativeInterface nativeInterface) {
        return () -> {
            try {
                // Zero first, then null, so a stale all-zero array can never be reused as real data
                if (reinitKey.getValue() != null) {
                    Arrays.fill(reinitKey.getValue(), (byte) 0x00);
                    reinitKey.setValue(null);
                }
                if (reinitIV.getValue() != null) {
                    Arrays.fill(reinitIV.getValue(), (byte) 0x00);
                    reinitIV.setValue(null);
                }
                if (reinitIVAndKey.getValue() != null) {
                    Arrays.fill(reinitIVAndKey.getValue(), (byte) 0x00);
                    reinitIVAndKey.setValue(null);
                }
                // Delete last so a failure here cannot skip the zeroing above
                if (!use_z_fast_command) {
                    if (ockCipherId != 0) {
                        nativeInterface.CIPHER_delete(ockCipherId);
                    }
                }
            } catch (Exception e) {
                if (OpenJCEPlusProvider.getDebug() != null) {
                    OpenJCEPlusProvider.getDebug().println("An error occurred while cleaning : " + e.getMessage());
                    e.printStackTrace();
                }
            }
        };
    }
}
