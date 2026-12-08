/*
 * Copyright IBM Corp. 2026
 *
 * This code is free software; you can redistribute it and/or modify it
 * under the terms provided by IBM in the LICENSE file that accompanied
 * this code, including the "Classpath" Exception described therein.
 */

#include <jni.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <openssl/err.h>
#include <openssl/evp.h>

#include "com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation.h"
#include "Padding.h"
#include "Utils.h"

/*
 * Native state behind the "cipherId" that is handed to Java.
 *
 * cached_context holds a snapshot of cipherCtx taken at the end of
 * CIPHER_init (key, IV and padding already applied). After a final
 * operation the Java layer sets needsReinit, and the next operation
 * restores cipherCtx from this snapshot so that the cipher can be reused
 * without passing the key and IV down again.
 */
typedef struct OSSLCipher {
    EVP_CIPHER     *cipher;
    EVP_CIPHER_CTX *cipherCtx;
    EVP_CIPHER_CTX *cached_context;
} OSSLCipher;

//============================================================================
/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    CIPHER_create
 * Signature: (JLjava/lang/String;)J
 */
JNIEXPORT jlong JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_CIPHER_1create(
    JNIEnv *env, jclass thisObj, jlong osslContextId, jstring cipherName) {

    OSSLCipher *osslCipher      = NULL;
    const char *cipherNameChars = NULL;
    jlong       cipherId        = 0;

    if (NULL == cipherName) {
        throwOSSLException(env, 0, "CIPHER_create: The specified Cipher name is null");
        return 0;
    }

    if (!(cipherNameChars = (*env)->GetStringUTFChars(env, cipherName, NULL))) {
        throwOSSLException(env, 0, "CIPHER_create: GetStringUTFChars() failed");
        return 0;
    }

    osslCipher = (OSSLCipher *)calloc(1, sizeof(OSSLCipher));
    if (NULL == osslCipher) {
        throwOSSLException(env, 0, "CIPHER_create: Error allocating OSSLCipher");
        goto cleanup;
    }

    osslCipher->cipher = EVP_CIPHER_fetch(NULL, cipherNameChars, NULL);
    if (NULL == osslCipher->cipher) {
        throwOSSLException(env, 0, "CIPHER_create: EVP_CIPHER_fetch failed");
        goto cleanup;
    }

    osslCipher->cipherCtx = EVP_CIPHER_CTX_new();
    if (NULL == osslCipher->cipherCtx) {
        throwOSSLException(env, 0, "CIPHER_create: EVP_CIPHER_CTX_new failed");
        goto cleanup;
    }

    osslCipher->cached_context = EVP_CIPHER_CTX_new();
    if (NULL == osslCipher->cached_context) {
        throwOSSLException(env, 0, "CIPHER_create: EVP_CIPHER_CTX_new failed for cached context");
        goto cleanup;
    }

    // Everything succeeded. Set cipherId to the created OSSLCipher.
    cipherId = (jlong)((intptr_t)osslCipher);

cleanup:
    (*env)->ReleaseStringUTFChars(env, cipherName, cipherNameChars);

    if ((0 == cipherId) && (NULL != osslCipher)) {
        EVP_CIPHER_CTX_free(osslCipher->cached_context);
        EVP_CIPHER_CTX_free(osslCipher->cipherCtx);
        EVP_CIPHER_free(osslCipher->cipher);
        free(osslCipher);
        osslCipher = NULL;
    }

    return cipherId;
}

//============================================================================
/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    CIPHER_init
 * Signature: (JJII[B[B)V
 */
JNIEXPORT void JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_CIPHER_1init(
    JNIEnv *env, jclass thisObj, jlong osslContextId, jlong cipherId,
    jint isEncrypt, jint paddingId, jbyteArray key, jbyteArray iv) {

    OSSLCipher    *osslCipher = (OSSLCipher *)((intptr_t)cipherId);
    unsigned char *keyNative  = NULL;
    unsigned char *ivNative   = NULL;
    jboolean       isCopy     = 0;
    int            padType    = 0;
    const char    *errMsg     = NULL;

    if ((NULL == osslCipher) || (NULL == osslCipher->cipher) || (NULL == key)) {
        throwOSSLException(env, 0, "CIPHER_init: The specified Cipher arguments are incorrect");
        return;
    }

    switch (paddingId) {
        case PADDING_NONE:
            padType = 0;
            break;
        case PADDING_PKCS5:
            padType = 1;
            break;
        default:
            throwOSSLException(env, 0, "CIPHER_init: Invalid padding type");
            return;
    }

    // OpenSSL reads a full key (and IV) from the pointers it is given, so make
    // sure the Java arrays are long enough. JNI calls are not allowed once the
    // arrays are pinned, so this has to be done up front.
    if ((*env)->GetArrayLength(env, key) < EVP_CIPHER_get_key_length(osslCipher->cipher)) {
        throwOSSLException(env, 0, "CIPHER_init: The specified key is too short");
        return;
    }
    if ((NULL != iv) &&
        ((*env)->GetArrayLength(env, iv) < EVP_CIPHER_get_iv_length(osslCipher->cipher))) {
        throwOSSLException(env, 0, "CIPHER_init: The specified IV is too short");
        return;
    }

    // iv can be null for ECB
    if (NULL != iv) {
        ivNative = (unsigned char *)((*env)->GetPrimitiveArrayCritical(env, iv, &isCopy));
        if (NULL == ivNative) {
            errMsg = "CIPHER_init: GetPrimitiveArrayCritical failed for iv";
            goto cleanup;
        }
    }

    keyNative = (unsigned char *)((*env)->GetPrimitiveArrayCritical(env, key, &isCopy));
    if (NULL == keyNative) {
        errMsg = "CIPHER_init: GetPrimitiveArrayCritical failed for key";
        goto cleanup;
    }

    if (1 != EVP_CipherInit_ex2(osslCipher->cipherCtx, osslCipher->cipher,
                                keyNative, ivNative, (0 != isEncrypt) ? 1 : 0, NULL)) {
        errMsg = "CIPHER_init: EVP_CipherInit_ex2 failed";
        goto cleanup;
    }

    if (1 != EVP_CIPHER_CTX_set_padding(osslCipher->cipherCtx, padType)) {
        errMsg = "CIPHER_init: EVP_CIPHER_CTX_set_padding failed";
        goto cleanup;
    }

    // Snapshot the freshly initialised context for later re-initialisation.
    if (1 != EVP_CIPHER_CTX_copy(osslCipher->cached_context, osslCipher->cipherCtx)) {
        errMsg = "CIPHER_init: EVP_CIPHER_CTX_copy failed for cached context";
        goto cleanup;
    }

cleanup:
    if (NULL != keyNative) {
        (*env)->ReleasePrimitiveArrayCritical(env, key, keyNative, JNI_ABORT);
    }
    if (NULL != ivNative) {
        (*env)->ReleasePrimitiveArrayCritical(env, iv, ivNative, JNI_ABORT);
    }

    if (NULL != errMsg) {
        ERR_clear_error();
        throwOSSLException(env, 0, errMsg);
    }
}

//============================================================================
/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    CIPHER_setPadding
 * Signature: (JJI)V
 */
JNIEXPORT void JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_CIPHER_1setPadding(
    JNIEnv *env, jclass thisObj, jlong osslContextId, jlong cipherId,
    jint paddingId) {

    OSSLCipher *osslCipher = (OSSLCipher *)((intptr_t)cipherId);
    int         padType    = 0;

    if ((NULL == osslCipher) || (NULL == osslCipher->cipherCtx)) {
        throwOSSLException(env, 0, "CIPHER_setPadding: The specified Cipher identifier is incorrect");
        return;
    }

    switch (paddingId) {
        case PADDING_NONE:
            padType = 0;
            break;
        case PADDING_PKCS5:
            padType = 1;
            break;
        default:
            throwOSSLException(env, 0, "CIPHER_setPadding: Invalid padding type");
            return;
    }

    if (1 != EVP_CIPHER_CTX_set_padding(osslCipher->cipherCtx, padType)) {
        ERR_clear_error();
        throwOSSLException(env, 0, "CIPHER_setPadding: EVP_CIPHER_CTX_set_padding failed");
    }
}

//============================================================================
/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    CIPHER_clean
 * Signature: (JJ)V
 */
JNIEXPORT void JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_CIPHER_1clean(
    JNIEnv *env, jclass thisObj, jlong osslContextId, jlong cipherId) {

    OSSLCipher *osslCipher = (OSSLCipher *)((intptr_t)cipherId);

    if ((NULL == osslCipher) || (NULL == osslCipher->cipherCtx)) {
        return;
    }

    if (1 != EVP_CIPHER_CTX_reset(osslCipher->cipherCtx)) {
        ERR_clear_error();
        throwOSSLException(env, 0, "CIPHER_clean: EVP_CIPHER_CTX_reset failed");
    }
}

//============================================================================
/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    CIPHER_getBlockSize
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_CIPHER_1getBlockSize(
    JNIEnv *env, jclass thisObj, jlong osslContextId, jlong cipherId) {

    OSSLCipher *osslCipher = (OSSLCipher *)((intptr_t)cipherId);

    if ((NULL == osslCipher) || (NULL == osslCipher->cipher)) {
        return 0;
    }
    return (jint)EVP_CIPHER_get_block_size(osslCipher->cipher);
}

//============================================================================
/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    CIPHER_getKeyLength
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_CIPHER_1getKeyLength(
    JNIEnv *env, jclass thisObj, jlong osslContextId, jlong cipherId) {

    OSSLCipher *osslCipher = (OSSLCipher *)((intptr_t)cipherId);

    if ((NULL == osslCipher) || (NULL == osslCipher->cipher)) {
        return 0;
    }
    return (jint)EVP_CIPHER_get_key_length(osslCipher->cipher);
}

//============================================================================
/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    CIPHER_getIVLength
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_CIPHER_1getIVLength(
    JNIEnv *env, jclass thisObj, jlong osslContextId, jlong cipherId) {

    OSSLCipher *osslCipher = (OSSLCipher *)((intptr_t)cipherId);

    if ((NULL == osslCipher) || (NULL == osslCipher->cipher)) {
        return 0;
    }
    return (jint)EVP_CIPHER_get_iv_length(osslCipher->cipher);
}

//============================================================================
/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    CIPHER_getOID
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_CIPHER_1getOID(
    JNIEnv *env, jclass thisObj, jlong osslContextId, jlong cipherId) {

    OSSLCipher *osslCipher = (OSSLCipher *)((intptr_t)cipherId);

    if ((NULL == osslCipher) || (NULL == osslCipher->cipher)) {
        return 0;
    }
    return (jint)EVP_CIPHER_get_type(osslCipher->cipher);
}

//============================================================================
// Update and final operations
//
// The four JNI entry points below (encrypt/decrypt, update/final) only differ
// in the OpenSSL calls that they make. The array handling is shared.
//============================================================================

/*
 * Restore the working context from the snapshot taken in CIPHER_init.
 * Returns 1 on success.
 */
static int CIPHER_reinit_internal(OSSLCipher *osslCipher) {
    return EVP_CIPHER_CTX_copy(osslCipher->cipherCtx, osslCipher->cached_context);
}

/*
 * Returns the number of bytes written to output, or a negative
 * FAIL_CIPHER_INTERNAL_* code on failure.
 */
static int CIPHER_update_internal(OSSLCipher *osslCipher, int isEncrypt,
                                  unsigned char *input, int inputLen,
                                  unsigned char *output, int needsReinit) {
    int outLen = 0;
    int rc     = 0;

    if (needsReinit && (1 != CIPHER_reinit_internal(osslCipher))) {
        ERR_clear_error();
        return isEncrypt ? FAIL_CIPHER_INTERNAL_ENCRYPTUPDATE
                         : FAIL_CIPHER_INTERNAL_DECRYPTUPDATE;
    }

    rc = isEncrypt
             ? EVP_EncryptUpdate(osslCipher->cipherCtx, output, &outLen, input, inputLen)
             : EVP_DecryptUpdate(osslCipher->cipherCtx, output, &outLen, input, inputLen);
    if (1 != rc) {
        ERR_clear_error();
        return isEncrypt ? FAIL_CIPHER_INTERNAL_ENCRYPTUPDATE
                         : FAIL_CIPHER_INTERNAL_DECRYPTUPDATE;
    }

    return outLen;
}

/*
 * Returns the number of bytes written to output, or a negative
 * FAIL_CIPHER_INTERNAL_* code on failure.
 */
static int CIPHER_final_internal(OSSLCipher *osslCipher, int isEncrypt,
                                 unsigned char *input, int inputLen,
                                 unsigned char *output, int needsReinit) {
    int updateOutlen = 0;
    int finalOutlen  = 0;
    int rc           = 0;

    if (needsReinit && (1 != CIPHER_reinit_internal(osslCipher))) {
        ERR_clear_error();
        return isEncrypt ? FAIL_CIPHER_INTERNAL_ENCRYPTFINAL
                         : FAIL_CIPHER_INTERNAL_DECRYPTFINAL;
    }

    if (inputLen > 0) {
        rc = isEncrypt
                 ? EVP_EncryptUpdate(osslCipher->cipherCtx, output, &updateOutlen, input, inputLen)
                 : EVP_DecryptUpdate(osslCipher->cipherCtx, output, &updateOutlen, input, inputLen);
        if (1 != rc) {
            ERR_clear_error();
            return isEncrypt ? FAIL_CIPHER_INTERNAL_ENCRYPTUPDATE
                             : FAIL_CIPHER_INTERNAL_DECRYPTUPDATE;
        }
    }

    if (isEncrypt) {
        rc = EVP_EncryptFinal_ex(osslCipher->cipherCtx, output + updateOutlen, &finalOutlen);
        if (1 != rc) {
            ERR_clear_error();
            return FAIL_CIPHER_INTERNAL_ENCRYPTFINAL;
        }
    } else {
        rc = EVP_DecryptFinal_ex(osslCipher->cipherCtx, output + updateOutlen, &finalOutlen);
        if (1 != rc) {
            // The Java layer maps a bad padding to BadPaddingException, so tell
            // it apart from other failures, as the OCK implementation does.
            unsigned long errCode = ERR_peek_last_error();
            const char   *errStr  = (0 != errCode) ? ERR_reason_error_string(errCode) : NULL;
            int           badPad  = (NULL != errStr) && (0 == strcmp(errStr, "bad decrypt"));

            ERR_clear_error();
            return badPad ? FAIL_CIPHER_INTERNAL_DECRYPTFINAL_BAD_PADDING_ERROR
                          : FAIL_CIPHER_INTERNAL_DECRYPTFINAL;
        }
    }

    return updateOutlen + finalOutlen;
}

/*
 * Pins the arrays, runs the requested operation and releases the arrays.
 * Failures of the cipher itself are reported to Java as a negative return
 * value. Failures to set up the call throw OpenSSLException.
 */
static jint CIPHER_process(JNIEnv *env, jlong cipherId, int isEncrypt, int isFinal,
                           jbyteArray input, jint inputOffset, jint inputLen,
                           jbyteArray output, jint outputOffset, jboolean needsReinit) {

    OSSLCipher    *osslCipher   = (OSSLCipher *)((intptr_t)cipherId);
    unsigned char *inputNative  = NULL;
    unsigned char *outputNative = NULL;
    jboolean       isCopy       = 0;
    int            result       = 0;
    const char    *errMsg       = NULL;

    if ((NULL == osslCipher) || (NULL == osslCipher->cipherCtx) || (NULL == output) ||
        ((inputLen > 0) && (NULL == input))) {
        throwOSSLException(env, 0, "CIPHER_process: The specified Cipher arguments are incorrect");
        return 0;
    }

    if (inputLen > 0) {
        inputNative = (unsigned char *)((*env)->GetPrimitiveArrayCritical(env, input, &isCopy));
        if (NULL == inputNative) {
            errMsg = "CIPHER_process: GetPrimitiveArrayCritical failed for input";
            goto cleanup;
        }
    }

    outputNative = (unsigned char *)((*env)->GetPrimitiveArrayCritical(env, output, &isCopy));
    if (NULL == outputNative) {
        errMsg = "CIPHER_process: GetPrimitiveArrayCritical failed for output";
        goto cleanup;
    }

    if (isFinal) {
        result = CIPHER_final_internal(osslCipher, isEncrypt,
                                       (NULL != inputNative) ? inputNative + inputOffset : NULL,
                                       (int)inputLen, outputNative + outputOffset,
                                       (JNI_FALSE != needsReinit));
    } else {
        result = CIPHER_update_internal(osslCipher, isEncrypt,
                                        (NULL != inputNative) ? inputNative + inputOffset : NULL,
                                        (int)inputLen, outputNative + outputOffset,
                                        (JNI_FALSE != needsReinit));
    }

cleanup:
    if (NULL != inputNative) {
        (*env)->ReleasePrimitiveArrayCritical(env, input, inputNative, JNI_ABORT);
    }
    if (NULL != outputNative) {
        (*env)->ReleasePrimitiveArrayCritical(env, output, outputNative, 0);
    }

    if (NULL != errMsg) {
        throwOSSLException(env, 0, errMsg);
        return 0;
    }

    return (jint)result;
}

//============================================================================
/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    CIPHER_encryptUpdate
 * Signature: (JJ[BII[BIZ)I
 */
JNIEXPORT jint JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_CIPHER_1encryptUpdate(
    JNIEnv *env, jclass thisObj, jlong osslContextId, jlong cipherId,
    jbyteArray plaintext, jint plaintextOffset, jint plaintextLen,
    jbyteArray ciphertext, jint ciphertextOffset, jboolean needsReinit) {

    return CIPHER_process(env, cipherId, 1, 0, plaintext, plaintextOffset, plaintextLen,
                          ciphertext, ciphertextOffset, needsReinit);
}

//============================================================================
/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    CIPHER_decryptUpdate
 * Signature: (JJ[BII[BIZ)I
 */
JNIEXPORT jint JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_CIPHER_1decryptUpdate(
    JNIEnv *env, jclass thisObj, jlong osslContextId, jlong cipherId,
    jbyteArray ciphertext, jint ciphertextOffset, jint ciphertextLen,
    jbyteArray plaintext, jint plaintextOffset, jboolean needsReinit) {

    return CIPHER_process(env, cipherId, 0, 0, ciphertext, ciphertextOffset, ciphertextLen,
                          plaintext, plaintextOffset, needsReinit);
}

//============================================================================
/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    CIPHER_encryptFinal
 * Signature: (JJ[BII[BIZ)I
 */
JNIEXPORT jint JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_CIPHER_1encryptFinal(
    JNIEnv *env, jclass thisObj, jlong osslContextId, jlong cipherId,
    jbyteArray plaintext, jint plaintextOffset, jint plaintextLen,
    jbyteArray ciphertext, jint ciphertextOffset, jboolean needsReinit) {

    return CIPHER_process(env, cipherId, 1, 1, plaintext, plaintextOffset, plaintextLen,
                          ciphertext, ciphertextOffset, needsReinit);
}

//============================================================================
/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    CIPHER_decryptFinal
 * Signature: (JJ[BII[BIZ)I
 */
JNIEXPORT jint JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_CIPHER_1decryptFinal(
    JNIEnv *env, jclass thisObj, jlong osslContextId, jlong cipherId,
    jbyteArray ciphertext, jint ciphertextOffset, jint ciphertextLen,
    jbyteArray plaintext, jint plaintextOffset, jboolean needsReinit) {

    return CIPHER_process(env, cipherId, 0, 1, ciphertext, ciphertextOffset, ciphertextLen,
                          plaintext, plaintextOffset, needsReinit);
}

//============================================================================
/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    CIPHER_delete
 * Signature: (JJ)V
 */
JNIEXPORT void JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_CIPHER_1delete(
    JNIEnv *env, jclass thisObj, jlong osslContextId, jlong cipherId) {

    OSSLCipher *osslCipher = (OSSLCipher *)((intptr_t)cipherId);

    if (NULL == osslCipher) {
        return;
    }

    EVP_CIPHER_CTX_free(osslCipher->cached_context);
    EVP_CIPHER_CTX_free(osslCipher->cipherCtx);
    EVP_CIPHER_free(osslCipher->cipher);
    free(osslCipher);
}
