/*
 * Copyright IBM Corp. 2023, 2026
 *
 * This code is free software; you can redistribute it and/or modify it
 * under the terms provided by IBM in the LICENSE file that accompanied
 * this code, including the "Classpath" Exception described therein.
 */

package com.ibm.crypto.plus.provider.base;

import com.ibm.crypto.plus.provider.ock.NativeOCKAdapterNonFIPS;
import java.nio.ByteBuffer;

class FastJNIBuffer {
    private long pointer;
    private ByteBuffer byteBuffer;
    private int capacity;

    public native int init();

    private FastJNIBuffer(int capacity) {
        byteBuffer = ByteBuffer.allocateDirect(capacity);
    }

    public long pointer() {
        return pointer;
    }

    public static FastJNIBuffer create(int capacity) {
        FastJNIBuffer b = new FastJNIBuffer(capacity);
        b.pointer = NativeOCKAdapterNonFIPS.getInstance().getByteBufferPointer(b.byteBuffer);
        b.capacity = capacity;
        return b;
    }

    public void put(int index, byte[] src, int offset, int length) {
        if (index + length > capacity) {
            throw new RuntimeException("Native array index out of bound.");
        }
        if (src != null) {
            byteBuffer.put(index, src, offset, length);
        }
    }

    public void get(int index, byte[] dst, int offset, int length) {
        if (index + length > capacity) {
            throw new RuntimeException("Native array index out of bound.");
        }
        if (dst != null) {
            byteBuffer.get(index, dst, offset, length);
        }
    }

    public void clear(int index, int length) {
        clearAction(index, length).run();
    }

    public Runnable clearAction(int index, int length) {
        if (index < 0 || length < 0 || length > capacity - index) {
            throw new RuntimeException("Native array index out of bound.");
        }
        final ByteBuffer buffer = this.byteBuffer;
        return () -> {
            if (length > 0) {
                buffer.put(index, new byte[length], 0, length);
            }
        };
    }
}
