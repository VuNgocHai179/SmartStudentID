package com.example.smartstudentid.model;

/** One title of the library catalog: all copies with the same title and author. */
public class LibraryTitleRecord {
    /** The lowest copy code of the title; any copy code names the title in a request. */
    private int titleCode;
    private String bookTitle;
    private String author;
    private int total;
    private int available;
    private int mineBorrowed;
    private int mineHeld;

    public int getTitleCode() {
        return titleCode;
    }

    public String getBookTitle() {
        return bookTitle != null ? bookTitle : "";
    }

    public String getAuthor() {
        return author != null ? author : "";
    }

    public int getTotal() {
        return total;
    }

    public int getAvailable() {
        return available;
    }

    public boolean isBorrowedByMe() {
        return mineBorrowed > 0;
    }

    public boolean isHeldForMe() {
        return mineHeld > 0;
    }

    public boolean isSameTitle(BookLoanRecord copy) {
        return copy != null && getBookTitle().equals(copy.getBookTitle()) && getAuthor().equals(copy.getAuthor());
    }
}
