package com.example.smartstudentid.model;

/**
 * Represents a student's smart card record stored on the card and synchronized with the server.
 */
public class StudentCardRecord {
    private String studentId;
    private String fullName;
    private String dob;
    private String className;
    private String department;
    private String defaultPin;
    private boolean cardLocked;
    private int trainingScore;
    private int attendanceCount;
    private boolean labAccessGranted;
    private String publicKeyModulusHex;
    private String publicKeyExponentHex;
    private String walletPublicKeyModulusHex;
    private String walletPublicKeyExponentHex;
    private String rawAesCiphertextHex;
    private int walletBalance = 0;
    private String cardSerial;
    private String cardStatus;
    private long issuedAt;
    private long expiresAt;
    private String revokeReason;
    private boolean mustChangePin;

    public StudentCardRecord() {
    }

    public StudentCardRecord(String studentId, String fullName, String dob, String className,
                             String department, String defaultPin, boolean cardLocked,
                             int trainingScore, int attendanceCount) {
        this.studentId = studentId;
        this.fullName = fullName;
        this.dob = dob;
        this.className = className;
        this.department = department;
        this.defaultPin = defaultPin;
        this.cardLocked = cardLocked;
        this.trainingScore = trainingScore;
        this.attendanceCount = attendanceCount;
        this.labAccessGranted = true;
    }

    /**
     * Parses a pipe-delimited UTF-8 string returned by INS 0x21 (MSSV|HoTen|NgaySinh|Lop|Khoa).
     */
    public static StudentCardRecord fromPipeDelimitedString(String raw) {
        StudentCardRecord record = new StudentCardRecord();
        if (raw == null || raw.isEmpty()) {
            return record;
        }
        String[] parts = raw.split("\\|");
        if (parts.length > 0) record.setStudentId(parts[0]);
        if (parts.length > 1) record.setFullName(parts[1]);
        if (parts.length > 2) record.setDob(parts[2]);
        if (parts.length > 3) record.setClassName(parts[3]);
        if (parts.length > 4) record.setDepartment(parts[4]);
        record.setTrainingScore(88);
        record.setAttendanceCount(12);
        record.setLabAccessGranted(true);
        return record;
    }

    public static final String NO_PROFILE_MESSAGE =
            "Chưa đọc được hồ sơ thẻ. Hãy đặt thẻ lên đầu đọc rồi đăng nhập lại.";

    /** The student ID of a cached profile, or "" when there is none. Never another student's ID. */
    public static String idOf(StudentCardRecord record) {
        return record != null && record.studentId != null ? record.studentId.trim() : "";
    }

    /**
     * Formats the profile into a pipe-delimited string for INS 0x20 encryption on the card.
     */
    public String toPipeDelimitedString() {
        return safe(studentId) + "|" + safe(fullName) + "|" + safe(dob) + "|"
                + safe(className) + "|" + safe(department);
    }

    private String safe(String val) {
        return val != null ? val.replace("|", " ").trim() : "";
    }

    public String getStudentId() {
        return studentId;
    }

    public void setStudentId(String studentId) {
        this.studentId = studentId;
    }

    public String getFullName() {
        return fullName;
    }

    public void setFullName(String fullName) {
        this.fullName = fullName;
    }

    public String getDob() {
        return dob;
    }

    public void setDob(String dob) {
        this.dob = dob;
    }

    public String getClassName() {
        return className;
    }

    public void setClassName(String className) {
        this.className = className;
    }

    public String getDepartment() {
        return department;
    }

    public void setDepartment(String department) {
        this.department = department;
    }

    public String getDefaultPin() {
        return defaultPin;
    }

    public void setDefaultPin(String defaultPin) {
        this.defaultPin = defaultPin;
    }

    public boolean isCardLocked() {
        return cardLocked;
    }

    public void setCardLocked(boolean cardLocked) {
        this.cardLocked = cardLocked;
    }

    public int getTrainingScore() {
        return trainingScore;
    }

    public void setTrainingScore(int trainingScore) {
        this.trainingScore = trainingScore;
    }

    public int getAttendanceCount() {
        return attendanceCount;
    }

    public void setAttendanceCount(int attendanceCount) {
        this.attendanceCount = attendanceCount;
    }

    public boolean isLabAccessGranted() {
        return labAccessGranted;
    }

    public void setLabAccessGranted(boolean labAccessGranted) {
        this.labAccessGranted = labAccessGranted;
    }

    public String getPublicKeyModulusHex() {
        return publicKeyModulusHex;
    }

    public void setPublicKeyModulusHex(String publicKeyModulusHex) {
        this.publicKeyModulusHex = publicKeyModulusHex;
    }

    public String getPublicKeyExponentHex() {
        return publicKeyExponentHex;
    }

    public void setPublicKeyExponentHex(String publicKeyExponentHex) {
        this.publicKeyExponentHex = publicKeyExponentHex;
    }

    public String getWalletPublicKeyModulusHex() {
        return walletPublicKeyModulusHex;
    }

    public void setWalletPublicKeyModulusHex(String walletPublicKeyModulusHex) {
        this.walletPublicKeyModulusHex = walletPublicKeyModulusHex;
    }

    public String getWalletPublicKeyExponentHex() {
        return walletPublicKeyExponentHex;
    }

    public void setWalletPublicKeyExponentHex(String walletPublicKeyExponentHex) {
        this.walletPublicKeyExponentHex = walletPublicKeyExponentHex;
    }

    public String getRawAesCiphertextHex() {
        return rawAesCiphertextHex;
    }

    public void setRawAesCiphertextHex(String rawAesCiphertextHex) {
        this.rawAesCiphertextHex = rawAesCiphertextHex;
    }

    public int getWalletBalance() {
        return walletBalance;
    }

    public void setWalletBalance(int walletBalance) {
        this.walletBalance = walletBalance;
    }

    public String getCardSerial() {
        return cardSerial;
    }

    public void setCardSerial(String cardSerial) {
        this.cardSerial = cardSerial;
    }

    public String getCardStatus() {
        return cardStatus;
    }

    public void setCardStatus(String cardStatus) {
        this.cardStatus = cardStatus;
    }

    public long getIssuedAt() {
        return issuedAt;
    }

    public void setIssuedAt(long issuedAt) {
        this.issuedAt = issuedAt;
    }

    public long getExpiresAt() {
        return expiresAt;
    }

    public void setExpiresAt(long expiresAt) {
        this.expiresAt = expiresAt;
    }

    public String getRevokeReason() {
        return revokeReason;
    }

    public void setRevokeReason(String revokeReason) {
        this.revokeReason = revokeReason;
    }

    public boolean isMustChangePin() {
        return mustChangePin;
    }

    public void setMustChangePin(boolean mustChangePin) {
        this.mustChangePin = mustChangePin;
    }

    public String getEffectiveStatus() {
        if (cardStatus != null && !cardStatus.trim().isEmpty()) {
            return cardStatus.trim().toUpperCase(java.util.Locale.ROOT);
        }
        return cardLocked ? "PIN_LOCKED" : "ACTIVE";
    }
}
