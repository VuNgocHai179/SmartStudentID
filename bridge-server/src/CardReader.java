import java.util.Arrays;
import java.util.List;
import javax.smartcardio.Card;
import javax.smartcardio.CardChannel;
import javax.smartcardio.CardException;
import javax.smartcardio.CardTerminal;
import javax.smartcardio.CommandAPDU;
import javax.smartcardio.ResponseAPDU;
import javax.smartcardio.TerminalFactory;

/**
 * The PC/SC reader and the card in it. The public key of SmartCampusApplet is read once, when the card is
 * attached, and tells which student's card it is. No PIN is needed for that.
 */
final class CardReader {

    private static final byte[] CAMPUS_AID = {
            (byte) 0xA0, 0x00, 0x00, 0x00, 0x62, 0x03, 0x01, 0x0C, 0x06, 0x01};

    private volatile CardChannel channel;
    private volatile String name = "";
    private volatile String campusModulusHex = "";
    private CardTerminal terminal;
    private boolean campusSelected;
    private boolean campusLocked;

    boolean isAttached() {
        return channel != null;
    }

    /** PC/SC name of the reader, empty when no card is attached. */
    String name() {
        return name;
    }

    /** Modulus of the campus key on the attached card, empty when it has none. */
    String campusModulusHex() {
        return campusModulusHex;
    }

    /** True when the last answer of SmartCampusApplet said that its PIN is locked. The wallet PIN does not count. */
    boolean isCampusLocked() {
        return campusLocked;
    }

    /** Attaches the first card found on any PC/SC reader. */
    boolean attachFirstCard() {
        try {
            List<CardTerminal> terminals = TerminalFactory.getDefault().terminals().list();
            for (CardTerminal t : terminals) {
                if (attach(t)) return true;
            }
        } catch (Exception ignored) {
            // No PC/SC service or no reader.
        }
        return false;
    }

    /** Attaches the card in this reader. False when there is none or it does not answer. */
    boolean attach(CardTerminal t) {
        try {
            if (!t.isCardPresent()) return false;
            attach(t.connect("*").getBasicChannel(), t.getName());
            terminal = t;
            return true;
        } catch (CardException e) {
            detach();
            return false;
        }
    }

    void attach(CardChannel newChannel, String readerName) throws CardException {
        detach();
        channel = newChannel;
        name = readerName;
        transmit(new CommandAPDU(0x00, 0xA4, 0x04, 0x00, CAMPUS_AID, 256));
        if (campusSelected) readCampusKey();
    }

    /** Connects again after a lost command, for example when the simulator was reset. */
    boolean reattach() {
        CardTerminal last = terminal;
        detach();
        return last != null && attach(last);
    }

    void detach() {
        CardChannel old = channel;
        channel = null;
        terminal = null;
        name = "";
        campusModulusHex = "";
        campusSelected = false;
        campusLocked = false;
        Card card = old != null ? old.getCard() : null;
        if (card != null) {
            try {
                card.disconnect(false);
            } catch (CardException ignored) {
                // The card is already gone.
            }
        }
    }

    /** False once the attached card has been taken out of its reader. */
    boolean isCardStillPresent() {
        if (channel == null) return false;
        if (terminal == null) return true;
        try {
            return terminal.isCardPresent();
        } catch (CardException e) {
            return false;
        }
    }

    ResponseAPDU transmit(CommandAPDU command) throws CardException {
        CardChannel current = channel;
        if (current == null) throw new CardException("no card attached");
        ResponseAPDU response = current.transmit(command);
        if (campusSelected && response.getSW() == 0x6983) campusLocked = true;
        if (response.getSW() != 0x9000) return response;
        if (command.getCLA() == 0x00 && command.getINS() == 0xA4) {
            campusSelected = Arrays.equals(CAMPUS_AID, command.getData());
            // The applet answers a SELECT with the PIN tries left.
            if (campusSelected && response.getData().length > 0) campusLocked = response.getData()[0] == 0;
        } else if (campusSelected && command.getINS() == 0x12) {
            if (command.getP1() != 0x02) campusLocked = command.getP1() == 0x01;
        } else if (campusSelected && command.getINS() == 0x13 && command.getP1() == 0x00) {
            readCampusKey();
        }
        return response;
    }

    private void readCampusKey() throws CardException {
        campusModulusHex = "";
        ResponseAPDU modulus = channel.transmit(new CommandAPDU(0x80, 0x13, 0x01, 0x00, 256));
        if (modulus.getSW() == 0x9000) {
            StringBuilder hex = new StringBuilder();
            for (byte b : modulus.getData()) hex.append(String.format("%02X", b & 0xFF));
            campusModulusHex = hex.toString();
        }
    }
}
