package com.example.smartstudentid.ui;

import static org.junit.Assert.assertEquals;

import com.example.smartstudentid.model.OnCardActivityLog;

import org.junit.Test;

import java.util.List;

public class CardSnapshotTest {

    @Test
    public void readsEveryWholeEntryOfTheChipActivityLog() {
        byte[] raw = {2,
                2, 0x01, 0x02, 0x00, 0x00, 0x01, 0x00,
                3, 0x00, 0x07, 0x65, 0x00, 0x00, 0x01};
        List<OnCardActivityLog> logs = CardSnapshot.parseActivityLog(raw);
        assertEquals(2, logs.size());
        assertEquals(2, logs.get(0).getActionType());
        assertEquals(0x0102, logs.get(0).getItemCode());
        assertEquals(3, logs.get(1).getActionType());
        assertEquals(0x65000001L, logs.get(1).getTimestampSeconds());
    }

    @Test
    public void aCutOffEntryIsDroppedAndAnEmptyAnswerGivesNoEntries() {
        byte[] cut = {2, 2, 0x01, 0x02, 0x00, 0x00, 0x01, 0x00, 3, 0x00};
        assertEquals(1, CardSnapshot.parseActivityLog(cut).size());
        assertEquals(0, CardSnapshot.parseActivityLog(new byte[0]).size());
        assertEquals(0, CardSnapshot.parseActivityLog(null).size());
    }

    @Test
    public void aCardNeverReadSaysSo() {
        assertEquals("Chưa đọc từ thẻ", CardSnapshot.readAtLabel(0L));
    }

    @Test
    public void theBalanceSaysItCameFromTheServerNotTheCard() {
        assertEquals("Chưa cập nhật số dư", CardSnapshot.balanceAtLabel(0L));
        assertEquals(true, CardSnapshot.balanceAtLabel(1_765_000_000_000L).startsWith("Số dư lúc "));
    }
}
