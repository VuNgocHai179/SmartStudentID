package com.example.smartstudentid.model;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class BookInfoTest {

    @Test
    public void everySeededTitleHasItsOwnCoverAndSummary() {
        assertEquals(BookInfo.JAVA_CARD, BookInfo.of("Java Card Technology for Smart Cards"));
        assertEquals(BookInfo.MOBILE_SECURITY, BookInfo.of("OWASP Mobile Security Testing Guide"));
        assertEquals(BookInfo.PERFORMANCE, BookInfo.of("High Performance Android Apps"));
        assertEquals(BookInfo.CRYPTOGRAPHY, BookInfo.of("Applied Cryptography & PKI Systems"));
        assertEquals(BookInfo.NETWORK_SECURITY, BookInfo.of("Cryptography and Network Security"));
        assertEquals(BookInfo.CARD_HANDBOOK, BookInfo.of("Smart Card Handbook (4th Edition)"));
        for (BookInfo info : BookInfo.values()) {
            if (info != BookInfo.GENERIC) assertFalse(info.name(), info.getSummary().isEmpty() || info.getTopic().isEmpty());
        }
    }

    @Test
    public void unknownOrMissingTitleFallsBackToTheGenericCover() {
        assertEquals(BookInfo.GENERIC, BookInfo.of("Giải tích 1"));
        assertEquals(BookInfo.GENERIC, BookInfo.of(""));
        assertEquals(BookInfo.GENERIC, BookInfo.of(null));
        assertTrue(BookInfo.GENERIC.getSummary().isEmpty());
        assertEquals(BookInfo.JAVA_CARD, BookInfo.of("  JAVA CARD Technology"));
    }
}
