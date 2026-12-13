package com.example.smartstudentid.model;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class LibraryQuotaTest {

    @Test
    public void remainingCountsLoansHoldsAndTheBooksBeingPicked() {
        assertEquals(5, LibraryQuota.remaining(0, 0, 0));
        assertEquals(2, LibraryQuota.remaining(2, 0, 1));
        assertEquals(1, LibraryQuota.remaining(1, 2, 1));
        assertTrue(LibraryQuota.canPickMore(3, 0, 1));
        assertFalse(LibraryQuota.canPickMore(4, 0, 1));
    }

    @Test
    public void remainingNeverGoesBelowZeroWhenTheCardIsAlreadyOverTheLimit() {
        assertEquals(0, LibraryQuota.remaining(6, 0, 0));
        assertEquals(0, LibraryQuota.remaining(5, 1, 2));
        assertFalse(LibraryQuota.canPickMore(5, 0, 0));
    }

    @Test
    public void availabilityShowsFreeCopiesOutOfAllCopies() {
        assertEquals("Còn 1/2", LibraryQuota.availabilityLabel(1, 2));
        assertEquals("Còn 0/3", LibraryQuota.availabilityLabel(0, 3));
        // a stale count is clamped into 0..total
        assertEquals("Còn 3/3", LibraryQuota.availabilityLabel(5, 3));
        assertEquals("Còn 0/0", LibraryQuota.availabilityLabel(-1, -2));
    }
}
