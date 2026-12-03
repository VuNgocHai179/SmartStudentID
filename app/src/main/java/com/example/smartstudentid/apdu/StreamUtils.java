package com.example.smartstudentid.apdu;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;

final class StreamUtils {

    private StreamUtils() {
    }

    /** Replaces InputStream.readAllBytes(), which only exists from API 33 while minSdk is 24. */
    static byte[] readFully(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] chunk = new byte[4096];
        int read;
        while ((read = in.read(chunk)) != -1) {
            out.write(chunk, 0, read);
        }
        return out.toByteArray();
    }
}
