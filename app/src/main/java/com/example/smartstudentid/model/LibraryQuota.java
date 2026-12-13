package com.example.smartstudentid.model;

/** The five-book limit of a card and how the catalog shows free copies. */
public final class LibraryQuota {

    public static final int MAX_BOOKS = 5;

    private LibraryQuota() {
    }

    /** Books still allowed after the loans, the copies held for a request and the books being picked now. */
    public static int remaining(int borrowed, int held, int selected) {
        int used = Math.max(0, borrowed) + Math.max(0, held) + Math.max(0, selected);
        return Math.max(0, MAX_BOOKS - used);
    }

    public static boolean canPickMore(int borrowed, int held, int selected) {
        return remaining(borrowed, held, selected) > 0;
    }

    /** "Còn x/y": free copies out of all copies of a title. */
    public static String availabilityLabel(int available, int total) {
        int all = Math.max(0, total);
        int free = Math.max(0, Math.min(all, available));
        return "Còn " + free + "/" + all;
    }
}
