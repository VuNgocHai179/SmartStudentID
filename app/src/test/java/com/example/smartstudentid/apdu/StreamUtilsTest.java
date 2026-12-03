package com.example.smartstudentid.apdu;

import static org.junit.Assert.assertArrayEquals;

import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Random;

public class StreamUtilsTest {

    @Test
    public void readsEmptyStream() throws IOException {
        assertArrayEquals(new byte[0], StreamUtils.readFully(new ByteArrayInputStream(new byte[0])));
    }

    @Test
    public void readsBodyLargerThanBufferFromShortReads() throws IOException {
        byte[] body = new byte[10_001];
        new Random(1).nextBytes(body);
        InputStream slow = new ByteArrayInputStream(body) {
            @Override
            public synchronized int read(byte[] b, int off, int len) {
                return super.read(b, off, Math.min(len, 7));
            }
        };
        assertArrayEquals(body, StreamUtils.readFully(slow));
    }
}
