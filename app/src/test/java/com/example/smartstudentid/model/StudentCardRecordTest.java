package com.example.smartstudentid.model;

import org.junit.Test;

import static org.junit.Assert.assertEquals;

public class StudentCardRecordTest {

    @Test
    public void missingProfileHasNoStudentId() {
        assertEquals("", StudentCardRecord.idOf(null));
        assertEquals("", StudentCardRecord.idOf(new StudentCardRecord()));
        assertEquals("", StudentCardRecord.idOf(StudentCardRecord.fromPipeDelimitedString("  |Nguyen Van A")));
    }

    @Test
    public void profileGivesItsOwnStudentId() {
        assertEquals("CT070301", StudentCardRecord.idOf(
                StudentCardRecord.fromPipeDelimitedString(" CT070301 |Nguyen Van A|01/01/2004|CT7A|ATTT")));
    }
}
