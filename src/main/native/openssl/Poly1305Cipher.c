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

#define POLY1305_TAG_SIZE 16

/*
 * Native state behind the "cipherId" that is handed to Java.
 *
 * Unlike SymmetricCipher.c no snapshot of the context is needed. The Java
 * layer (base/Poly1305Cipher) calls POLY1305CIPHER_init again with the saved
 * key and nonce whenever the cipher is reused after a final operation.
 */
typedef struct OSSLPoly1305Cipher {
    EVP_CIPHER     *cipher;
    EVP_CIPHER_CTX *cipherCtx;
} OSSLPoly1305Cipher;

//============================================================================
/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    POLY1305CIPHER_create
 * Signature: (JLjava/lang/String;)J
 */
JNIEXPORT jlong JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_POLY1305CIPHER_1create(
    JNIEnv *env, jclass thisObj, jlong osslContextId, jstring cipherName) {

    OSSLPoly1305Cipher *osslCipher      = NULL;
    const char         *cipherNameChars = NULL;
    jlong               cipherId        = 0;

    if (NULL == cipherName) {
        throwOSSLException(env, 0, "POLY1305CIPHER_create: The specified Cipher name is null");
        return 0;
    }

    if (!(cipherNameChars = (*env)->GetStringUTFChars(env, cipherName, NULL))) {
        throwOSSLException(env, 0, "POLY1305CIPHER_create: GetStringUTFChars() failed");
        return 0;
    }

    osslCipher = (OSSLPoly1305Cipher *)calloc(1, sizeof(OSSLPoly1305Cipher));
    if (NULL == osslCipher) {
        throwOSSLException(env, 0, "POLY1305CIPHER_create: Error allocating OSSLPoly1305Cipher");
        goto cleanup;
    }

    osslCipher->cipher = EVP_CIPHER_fetch(NULL, cipherNameChars, NULL);
    if (NULL == osslCipher->cipher) {
        ERR_clear_error();
        throwOSSLException(env, 0, "POLY1305CIPHER_create: EVP_CIPHER_fetch failed");
        goto cleanup;
    }

    osslCipher->cipherCtx = EVP_CIPHER_CTX_new();
    if (NULL == osslCipher->cipherCtx) {
        throwOSSLException(env, 0, "POLY1305CIPHER_create: EVP_CIPHER_CTX_new failed");
        goto cleanup;
    }

    // Everything succeeded. Set cipherId to the created OSSLPoly1305Cipher.
    cipherId = (jlong)((intptr_t)osslCipher);

cleanup:
    (*env)->ReleaseStringUTFChars(env, cipherName, cipherNameChars);

    if ((0 == cipherId) && (NULL != osslCipher)) {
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
 * Method:    POLY1305CIPHER_init
 * Signature: (JJI[B[B)V
 */
JNIEXPORT void JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_POLY1305CIPHER_1init(
    JNIEnv *env, jclass thisObj, jlong osslContextId, jlong cipherId,
    jint isEncrypt, jbyteArray key, jbyteArray iv) {

    OSSLPoly1305Cipher *osslCipher = (OSSLPoly1305Cipher *)((intptr_t)cipherId);
    unsigned char      *keyNative  = NULL;
    unsigned char      *ivNative   = NULL;
    jboolean            isCopy     = 0;
    const char         *errMsg     = NULL;

    if ((NULL == osslCipher) || (NULL == osslCipher->cipher) || (NULL == key)) {
        throwOSSLException(env, 0, "POLY1305CIPHER_init: The specified Poly1305Cipher arguments are incorrect");
        return;
    }

    // OpenSSL reads a full key (and IV) from the pointers it is given, so make
    // sure the Java arrays are long enough. JNI calls are not allowed once the
    // arrays are pinned, so this has to be done up front.
    if ((*env)->GetArrayLength(env, key) < EVP_CIPHER_get_key_length(osslCipher->cipher)) {
        throwOSSLException(env, 0, "POLY1305CIPHER_init: The specified key is too short");
        return;
    }
    if ((NULL != iv) &&
        ((*env)->GetArrayLength(env, iv) < EVP_CIPHER_get_iv_length(osslCipher->cipher))) {
        throwOSSLException(env, 0, "POLY1305CIPHER_init: The specified IV is too short");
        return;
    }

    if (NULL != iv) {
        ivNative = (unsigned char *)((*env)->GetPrimitiveArrayCritical(env, iv, &isCopy));
        if (NULL == ivNative) {
            errMsg = "POLY1305CIPHER_init: GetPrimitiveArrayCritical failed for iv";
            goto cleanup;
        }
    }

    keyNative = (unsigned char *)((*env)->GetPrimitiveArrayCritical(env, key, &isCopy));
    if (NULL == keyNative) {
        errMsg = "POLY1305CIPHER_init: GetPrimitiveArrayCritical failed for key";
        goto cleanup;
    }

    if (1 != EVP_CipherInit_ex2(osslCipher->cipherCtx, osslCipher->cipher,
                                keyNative, ivNative, (0 != isEncrypt) ? 1 : 0, NULL)) {
        errMsg = "POLY1305CIPHER_init: EVP_CipherInit_ex2 failed";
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
 * Method:    POLY1305CIPHER_clean
 * Signature: (JJ)V
 */
JNIEXPORT void JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_POLY1305CIPHER_1clean(
    JNIEnv *env, jclass thisObj, jlong osslContextId, jlong cipherId) {

    OSSLPoly1305Cipher *osslCipher = (OSSLPoly1305Cipher *)((intptr_t)cipherId);

    if ((NULL == osslCipher) || (NULL == osslCipher->cipherCtx)) {
        return;
    }

    if (1 != EVP_CIPHER_CTX_reset(osslCipher->cipherCtx)) {
        ERR_clear_error();
        throwOSSLException(env, 0, "POLY1305CIPHER_clean: EVP_CIPHER_CTX_reset failed");
    }
}

//============================================================================
/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    POLY1305CIPHER_setPadding
 * Signature: (JJI)V
 */
JNIEXPORT void JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_POLY1305CIPHER_1setPadding(
    JNIEnv *env, jclass thisObj, jlong osslContextId, jlong cipherId,
    jint paddingId) {

    OSSLPoly1305Cipher *osslCipher = (OSSLPoly1305Cipher *)((intptr_t)cipherId);
    int                 padType    = 0;

    if ((NULL == osslCipher) || (NULL == osslCipher->cipherCtx)) {
        throwOSSLException(env, 0, "POLY1305CIPHER_setPadding: The specified Poly1305Cipher identifier is incorrect");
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
            throwOSSLException(env, 0, "POLY1305CIPHER_setPadding: Invalid padding type");
            return;
    }

    if (1 != EVP_CIPHER_CTX_set_padding(osslCipher->cipherCtx, padType)) {
        ERR_clear_error();
        throwOSSLException(env, 0, "POLY1305CIPHER_setPadding: EVP_CIPHER_CTX_set_padding failed");
    }
}

//============================================================================
/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    POLY1305CIPHER_getBlockSize
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_POLY1305CIPHER_1getBlockSize(
    JNIEnv *env, jclass thisObj, jlong osslContextId, jlong cipherId) {

    OSSLPoly1305Cipher *osslCipher = (OSSLPoly1305Cipher *)((intptr_t)cipherId);

    if ((NULL == osslCipher) || (NULL == osslCipher->cipher)) {
        return 0;
    }
    return (jint)EVP_CIPHER_get_block_size(osslCipher->cipher);
}

//============================================================================
/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    POLY1305CIPHER_getKeyLength
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_POLY1305CIPHER_1getKeyLength(
    JNIEnv *env, jclass thisObj, jlong osslContextId, jlong cipherId) {

    OSSLPoly1305Cipher *osslCipher = (OSSLPoly1305Cipher *)((intptr_t)cipherId);

    if ((NULL == osslCipher) || (NULL == osslCipher->cipher)) {
        return 0;
    }
    return (jint)EVP_CIPHER_get_key_length(osslCipher->cipher);
}

//============================================================================
/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    POLY1305CIPHER_getIVLength
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_POLY1305CIPHER_1getIVLength(
    JNIEnv *env, jclass thisObj, jlong osslContextId, jlong cipherId) {

    OSSLPoly1305Cipher *osslCipher = (OSSLPoly1305Cipher *)((intptr_t)cipherId);

    if ((NULL == osslCipher) || (NULL == osslCipher->cipher)) {
        return 0;
    }
    return (jint)EVP_CIPHER_get_iv_length(osslCipher->cipher);
}

//============================================================================
/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    POLY1305CIPHER_getOID
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_POLY1305CIPHER_1getOID(
    JNIEnv *env, jclass thisObj, jlong osslContextId, jlong cipherId) {

    OSSLPoly1305Cipher *osslCipher = (OSSLPoly1305Cipher *)((intptr_t)cipherId);

    if ((NULL == osslCipher) || (NULL == osslCipher->cipher)) {
        return 0;
    }
    return (jint)EVP_CIPHER_get_type(osslCipher->cipher);
}

//============================================================================
// Update and final operations
//
// The update entry points handle both data and AAD. The Java layer passes a
// null output array for AAD, which maps to a NULL output pointer in OpenSSL.
//
// The final entry points run the last chunk of data through the cipher and
// then finish the operation. Encrypt returns the tag in the "tag" array,
// decrypt takes the expected tag from it. A tag mismatch surfaces as an
// OpenSSLException with code 0, which ChaCha20Poly1305Cipher turns into an
// AEADBadTagException.
//============================================================================

/*
 * Returns the number of bytes written to output.
 */
static jint POLY1305_update(JNIEnv *env, jlong cipherId, int isEncrypt,
                            jbyteArray input, jint inputOffset, jint inputLen,
                            jbyteArray output, jint outputOffset) {

    OSSLPoly1305Cipher *osslCipher   = (OSSLPoly1305Cipher *)((intptr_t)cipherId);
    unsigned char      *inputNative  = NULL;
    unsigned char      *outputNative = NULL;
    jboolean            isCopy       = 0;
    int                 outLen       = 0;
    int                 rc           = 0;
    const char         *errMsg       = NULL;

    if ((NULL == osslCipher) || (NULL == osslCipher->cipherCtx) || (NULL == input)) {
        throwOSSLException(env, 0, "POLY1305CIPHER_update: The specified Poly1305Cipher arguments are incorrect");
        return 0;
    }

    inputNative = (unsigned char *)((*env)->GetPrimitiveArrayCritical(env, input, &isCopy));
    if (NULL == inputNative) {
        errMsg = "POLY1305CIPHER_update: GetPrimitiveArrayCritical failed for input";
        goto cleanup;
    }

    // Output is null for an AAD update
    if (NULL != output) {
        outputNative = (unsigned char *)((*env)->GetPrimitiveArrayCritical(env, output, &isCopy));
        if (NULL == outputNative) {
            errMsg = "POLY1305CIPHER_update: GetPrimitiveArrayCritical failed for output";
            goto cleanup;
        }
    }

    rc = isEncrypt
             ? EVP_EncryptUpdate(osslCipher->cipherCtx,
                                 (NULL != outputNative) ? outputNative + outputOffset : NULL,
                                 &outLen, inputNative + inputOffset, (int)inputLen)
             : EVP_DecryptUpdate(osslCipher->cipherCtx,
                                 (NULL != outputNative) ? outputNative + outputOffset : NULL,
                                 &outLen, inputNative + inputOffset, (int)inputLen);
    if (1 != rc) {
        errMsg = isEncrypt ? "POLY1305CIPHER_update: EVP_EncryptUpdate failed"
                           : "POLY1305CIPHER_update: EVP_DecryptUpdate failed";
        goto cleanup;
    }

cleanup:
    if (NULL != inputNative) {
        (*env)->ReleasePrimitiveArrayCritical(env, input, inputNative, JNI_ABORT);
    }
    if (NULL != outputNative) {
        (*env)->ReleasePrimitiveArrayCritical(env, output, outputNative, 0);
    }

    if (NULL != errMsg) {
        ERR_clear_error();
        throwOSSLException(env, 0, errMsg);
        return 0;
    }

    return (jint)outLen;
}

/*
 * Returns the number of bytes written to output, not counting the tag.
 */
static jint POLY1305_final(JNIEnv *env, jlong cipherId, int isEncrypt,
                           jbyteArray input, jint inputOffset, jint inputLen,
                           jbyteArray output, jint outputOffset, jbyteArray tag) {

    OSSLPoly1305Cipher *osslCipher   = (OSSLPoly1305Cipher *)((intptr_t)cipherId);
    unsigned char      *inputNative  = NULL;
    unsigned char      *outputNative = NULL;
    unsigned char      *tagNative    = NULL;
    jboolean            isCopy       = 0;
    int                 updateOutlen = 0;
    int                 finalOutlen  = 0;
    const char         *errMsg       = NULL;

    if ((NULL == osslCipher) || (NULL == osslCipher->cipherCtx) || (NULL == output) ||
        (NULL == tag) || ((inputLen > 0) && (NULL == input))) {
        throwOSSLException(env, 0, "POLY1305CIPHER_final: The specified Poly1305Cipher arguments are incorrect");
        return 0;
    }

    if ((*env)->GetArrayLength(env, tag) < POLY1305_TAG_SIZE) {
        throwOSSLException(env, 0, "POLY1305CIPHER_final: The specified tag is too short");
        return 0;
    }

    if (inputLen > 0) {
        inputNative = (unsigned char *)((*env)->GetPrimitiveArrayCritical(env, input, &isCopy));
        if (NULL == inputNative) {
            errMsg = "POLY1305CIPHER_final: GetPrimitiveArrayCritical failed for input";
            goto cleanup;
        }
    }

    outputNative = (unsigned char *)((*env)->GetPrimitiveArrayCritical(env, output, &isCopy));
    if (NULL == outputNative) {
        errMsg = "POLY1305CIPHER_final: GetPrimitiveArrayCritical failed for output";
        goto cleanup;
    }

    tagNative = (unsigned char *)((*env)->GetPrimitiveArrayCritical(env, tag, &isCopy));
    if (NULL == tagNative) {
        errMsg = "POLY1305CIPHER_final: GetPrimitiveArrayCritical failed for tag";
        goto cleanup;
    }

    if (isEncrypt) {
        if ((inputLen > 0) &&
            (1 != EVP_EncryptUpdate(osslCipher->cipherCtx, outputNative + outputOffset,
                                    &updateOutlen, inputNative + inputOffset, (int)inputLen))) {
            errMsg = "POLY1305CIPHER_final: EVP_EncryptUpdate failed";
            goto cleanup;
        }

        if (1 != EVP_EncryptFinal_ex(osslCipher->cipherCtx,
                                     outputNative + outputOffset + updateOutlen, &finalOutlen)) {
            errMsg = "POLY1305CIPHER_final: EVP_EncryptFinal_ex failed";
            goto cleanup;
        }

        if (1 != EVP_CIPHER_CTX_ctrl(osslCipher->cipherCtx, EVP_CTRL_AEAD_GET_TAG,
                                     POLY1305_TAG_SIZE, tagNative)) {
            errMsg = "POLY1305CIPHER_final: EVP_CTRL_AEAD_GET_TAG failed";
            goto cleanup;
        }
    } else {
        if ((inputLen > 0) &&
            (1 != EVP_DecryptUpdate(osslCipher->cipherCtx, outputNative + outputOffset,
                                    &updateOutlen, inputNative + inputOffset, (int)inputLen))) {
            errMsg = "POLY1305CIPHER_final: EVP_DecryptUpdate failed";
            goto cleanup;
        }

        if (1 != EVP_CIPHER_CTX_ctrl(osslCipher->cipherCtx, EVP_CTRL_AEAD_SET_TAG,
                                     POLY1305_TAG_SIZE, tagNative)) {
            errMsg = "POLY1305CIPHER_final: EVP_CTRL_AEAD_SET_TAG failed";
            goto cleanup;
        }

        // Fails when the tag does not match
        if (1 != EVP_DecryptFinal_ex(osslCipher->cipherCtx,
                                     outputNative + outputOffset + updateOutlen, &finalOutlen)) {
            errMsg = "POLY1305CIPHER_final: EVP_DecryptFinal_ex failed (tag mismatch)";
            goto cleanup;
        }
    }

cleanup:
    if (NULL != inputNative) {
        (*env)->ReleasePrimitiveArrayCritical(env, input, inputNative, JNI_ABORT);
    }
    if (NULL != outputNative) {
        (*env)->ReleasePrimitiveArrayCritical(env, output, outputNative, 0);
    }
    if (NULL != tagNative) {
        // On decrypt the tag is only an input, but writing it back is harmless.
        (*env)->ReleasePrimitiveArrayCritical(env, tag, tagNative, 0);
    }

    if (NULL != errMsg) {
        ERR_clear_error();
        throwOSSLException(env, 0, errMsg);
        return 0;
    }

    return (jint)(updateOutlen + finalOutlen);
}

//============================================================================
/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    POLY1305CIPHER_encryptUpdate
 * Signature: (JJ[BII[BI)I
 */
JNIEXPORT jint JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_POLY1305CIPHER_1encryptUpdate(
    JNIEnv *env, jclass thisObj, jlong osslContextId, jlong cipherId,
    jbyteArray plaintext, jint plaintextOffset, jint plaintextLen,
    jbyteArray ciphertext, jint ciphertextOffset) {

    return POLY1305_update(env, cipherId, 1, plaintext, plaintextOffset, plaintextLen,
                           ciphertext, ciphertextOffset);
}

//============================================================================
/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    POLY1305CIPHER_decryptUpdate
 * Signature: (JJ[BII[BI)I
 */
JNIEXPORT jint JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_POLY1305CIPHER_1decryptUpdate(
    JNIEnv *env, jclass thisObj, jlong osslContextId, jlong cipherId,
    jbyteArray ciphertext, jint ciphertextOffset, jint ciphertextLen,
    jbyteArray plaintext, jint plaintextOffset) {

    return POLY1305_update(env, cipherId, 0, ciphertext, ciphertextOffset, ciphertextLen,
                           plaintext, plaintextOffset);
}

//============================================================================
/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    POLY1305CIPHER_encryptFinal
 * Signature: (JJ[BII[BI[B)I
 */
JNIEXPORT jint JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_POLY1305CIPHER_1encryptFinal(
    JNIEnv *env, jclass thisObj, jlong osslContextId, jlong cipherId,
    jbyteArray plaintext, jint plaintextOffset, jint plaintextLen,
    jbyteArray ciphertext, jint ciphertextOffset, jbyteArray tag) {

    return POLY1305_final(env, cipherId, 1, plaintext, plaintextOffset, plaintextLen,
                          ciphertext, ciphertextOffset, tag);
}

//============================================================================
/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    POLY1305CIPHER_decryptFinal
 * Signature: (JJ[BII[BI[B)I
 */
JNIEXPORT jint JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_POLY1305CIPHER_1decryptFinal(
    JNIEnv *env, jclass thisObj, jlong osslContextId, jlong cipherId,
    jbyteArray ciphertext, jint ciphertextOffset, jint ciphertextLen,
    jbyteArray plaintext, jint plaintextOffset, jbyteArray tag) {

    return POLY1305_final(env, cipherId, 0, ciphertext, ciphertextOffset, ciphertextLen,
                          plaintext, plaintextOffset, tag);
}

//============================================================================
/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    POLY1305CIPHER_delete
 * Signature: (JJ)V
 */
JNIEXPORT void JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_POLY1305CIPHER_1delete(
    JNIEnv *env, jclass thisObj, jlong osslContextId, jlong cipherId) {

    OSSLPoly1305Cipher *osslCipher = (OSSLPoly1305Cipher *)((intptr_t)cipherId);

    if (NULL == osslCipher) {
        // Nothing to do
        return;
    }

    EVP_CIPHER_CTX_free(osslCipher->cipherCtx);
    EVP_CIPHER_free(osslCipher->cipher);
    free(osslCipher);
}
