package com.example.smartstudentid.model;

import java.util.ArrayList;
import java.util.List;

/** A borrow or return request sent from the phone; the counter completes it after the card is tapped (no PIN required). */
public class LibraryRequestRecord {
    public static final String KIND_BORROW = "BORROW";
    public static final String KIND_RETURN = "RETURN";

    public static final String PENDING = "PENDING";
    public static final String APPROVED = "APPROVED";
    public static final String REJECTED = "REJECTED";
    public static final String CANCELLED = "CANCELLED";
    public static final String EXPIRED = "EXPIRED";

    private long requestId;
    private String studentId;
    private String kind;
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

    public String getKind() {
        return KIND_RETURN.equalsIgnoreCase(kind) ? KIND_RETURN : KIND_BORROW;
    }

    public boolean isReturn() {
        return KIND_RETURN.equals(getKind());
    }

    public String getStatus() {
        return status != null ? status : "";
    }

    public boolean isPending() {
        return PENDING.equals(status);
    }

    public boolean containsBookCode(int bookCode) {
        for (Item item : getItems()) {
            if (item != null && item.getBookCode() == bookCode) {
                return true;
            }
        }
        return false;
    }

    public static LibraryRequestRecord latestOfKind(List<LibraryRequestRecord> requests, boolean returnKind) {
        if (requests == null) return null;
        for (LibraryRequestRecord r : requests) {
            if (r != null && r.isReturn() == returnKind) {
                return r;
            }
        }
        return null;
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
