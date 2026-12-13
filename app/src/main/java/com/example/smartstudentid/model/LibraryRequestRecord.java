package com.example.smartstudentid.model;

import java.util.ArrayList;
import java.util.List;

/** A borrow request sent from the phone; the counter lends it after the card is tapped and the PIN typed. */
public class LibraryRequestRecord {
    public static final String PENDING = "PENDING";
    public static final String APPROVED = "APPROVED";
    public static final String REJECTED = "REJECTED";
    public static final String CANCELLED = "CANCELLED";
    public static final String EXPIRED = "EXPIRED";

    private long requestId;
    private String studentId;
    private String status;
    private long createdAt;
    private long expiresAt;
    private long decidedAt;
    private String note;
    private List<Item> items;

    public static class Item {
        private int bookCode;
        private String bookTitle;
        private String author;
        private String status;

        public int getBookCode() {
            return bookCode;
        }

        public String getBookTitle() {
            return bookTitle != null ? bookTitle : "";
        }

        public String getAuthor() {
            return author != null ? author : "";
        }

        public String getStatus() {
            return status != null ? status : "";
        }
    }

    public long getRequestId() {
        return requestId;
    }

    public String getStudentId() {
        return studentId;
    }

    public String getStatus() {
        return status != null ? status : "";
    }

    public boolean isPending() {
        return PENDING.equals(status);
    }

    public long getCreatedAt() {
        return createdAt;
    }

    public long getExpiresAt() {
        return expiresAt;
    }

    public long getDecidedAt() {
        return decidedAt;
    }

    public String getNote() {
        return note != null ? note : "";
    }

    public List<Item> getItems() {
        return items != null ? items : new ArrayList<>();
    }
}
