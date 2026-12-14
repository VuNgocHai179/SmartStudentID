package com.example.smartstudentid.model;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;

import org.junit.Test;

import java.lang.reflect.Type;
import java.util.ArrayList;
import java.util.List;

public class LibraryRequestRecordTest {

    private final Gson gson = new Gson();

    @Test
    public void deserializesKindAndSplitsLatestBorrowAndReturnRequests() {
        String json = "["
                + "{\"requestId\":12,\"studentId\":\"CT070318\",\"kind\":\"RETURN\",\"status\":\"PENDING\","
                + "\"createdAt\":200,\"expiresAt\":500,\"decidedAt\":0,\"note\":\"\","
                + "\"items\":[{\"bookCode\":2817,\"bookTitle\":\"Sach thu A\",\"author\":\"Tac gia A\",\"status\":\"RETURNING\"}]},"
                + "{\"requestId\":11,\"studentId\":\"CT070318\",\"status\":\"APPROVED\","
                + "\"createdAt\":100,\"expiresAt\":400,\"decidedAt\":150,\"note\":\"\","
                + "\"items\":[{\"bookCode\":2817,\"bookTitle\":\"Sach thu A\",\"author\":\"Tac gia A\",\"status\":\"BORROWED\"}]}"
                + "]";
        Type type = new TypeToken<ArrayList<LibraryRequestRecord>>() {}.getType();
        List<LibraryRequestRecord> list = gson.fromJson(json, type);

        LibraryRequestRecord latestReturn = LibraryRequestRecord.latestOfKind(list, true);
        LibraryRequestRecord latestBorrow = LibraryRequestRecord.latestOfKind(list, false);

        assertNotNull(latestReturn);
        assertEquals(12L, latestReturn.getRequestId());
        assertTrue(latestReturn.isReturn());
        assertEquals(LibraryRequestRecord.KIND_RETURN, latestReturn.getKind());
        assertTrue(latestReturn.isPending());
        assertTrue(latestReturn.containsBookCode(2817));
        assertFalse(latestReturn.containsBookCode(2818));

        assertNotNull(latestBorrow);
        assertEquals(11L, latestBorrow.getRequestId());
        assertFalse(latestBorrow.isReturn());
        assertEquals(LibraryRequestRecord.KIND_BORROW, latestBorrow.getKind());
        assertFalse(latestBorrow.isPending());
    }

    @Test
    public void latestOfKindReturnsNullWhenAbsent() {
        assertNull(LibraryRequestRecord.latestOfKind(null, true));
        assertNull(LibraryRequestRecord.latestOfKind(new ArrayList<>(), false));
    }
}
