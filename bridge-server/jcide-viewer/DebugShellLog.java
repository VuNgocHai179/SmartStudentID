import java.util.ArrayList;
import java.util.List;

/**
 * Reads the text of the JCIDE Debug Shell. "<<" is a command sent to the card and ">>" is its response. The
 * VReader/JCVM lines repeat the same commands and can sit between the two, so they are skipped.
 */
final class DebugShellLog {

    /** One command and its response. sw is -1 while the card has not answered. */
    static final class Exchange {
        final byte[] command;
        final String applet;
        byte[] data = new byte[0];
        int sw = -1;

        Exchange(byte[] command, String applet) {
            this.command = command;
            this.applet = applet;
        }

        /** False for the commands JCIDE and Windows send by themselves. */
        boolean isFromProject() {
            return !applet.equals(SYSTEM);
        }

        boolean isAvatarChunk() {
            return isFromProject() && (command[1] == 0x22 || command[1] == 0x23);
        }

        /** CLA INS and the status word, to find the same lines in JCIDE. Never the data, which can be a PIN. */
        String code() {
            return String.format("%02X %02X → %s", command[0] & 0xFF, command[1] & 0xFF,
                    sw < 0 ? "..." : String.format("%02X %02X", sw >> 8, sw & 0xFF));
        }

        /** Both lines as in JCIDE, with PIN and PUK bytes hidden and long data shortened. */
        String hex() {
            boolean secret = command[0] == (byte) 0x80 && command[1] >= 0x10 && command[1] <= 0x12;
            String sent = "<< " + shortHex(command, secret ? 5 : command.length);
            if (sw < 0) return sent;
            byte[] response = java.util.Arrays.copyOf(data, data.length + 2);
            response[data.length] = (byte) (sw >> 8);
            response[data.length + 1] = (byte) sw;
            return sent + "\n>> " + shortHex(response, response.length);
        }

        String request() {
            return ApduTranslator.explainApduCommand(command);
        }

        String result() {
            if (sw < 0) return "Đang chờ thẻ trả lời...";
            String text = ApduTranslator.explainApduResponse(command, data, sw);
            return sw != 0x9000 || text.toLowerCase().contains("thành công") ? text : "Thành công — " + text;
        }
    }

    static final String CAMPUS = "Thẻ SV";
    static final String WALLET = "Ví";
    static final String SYSTEM = "Hệ thống";
    private static final int MAX_HEX_BYTES = 24;

    private DebugShellLog() {
    }

    static List<Exchange> parse(String text) {
        List<Exchange> result = new ArrayList<>();
        String selected = SYSTEM;
        Exchange pending = null;
        for (String line : text.split("[\\r\\n]+")) {
            if (line.startsWith("<<")) {
                byte[] command = hexToBytes(line.substring(2));
                pending = null;
                if (command == null || command.length < 4) continue;
                pending = new Exchange(command, appletOf(command, selected));
                result.add(pending);
            } else if (line.startsWith(">>") && pending != null) {
                byte[] response = hexToBytes(line.substring(2));
                if (response == null || response.length < 2) continue;
                int n = response.length - 2;
                pending.data = java.util.Arrays.copyOf(response, n);
                pending.sw = ((response[n] & 0xFF) << 8) | (response[n + 1] & 0xFF);
                if (ApduTranslator.isSelect(pending.command) && pending.sw == 0x9000) selected = pending.applet;
                pending = null;
            }
        }
        return result;
    }

    private static String appletOf(byte[] command, String selected) {
        if (ApduTranslator.isSelect(command)) {
            String label = ApduTranslator.describeApdu(command)[0];
            return label.contains("SmartCampusApplet") ? CAMPUS : label.contains("BankWalletApplet") ? WALLET : SYSTEM;
        }
        return command[0] == (byte) 0x80 ? selected : SYSTEM;
    }

    /** Bytes from index visible on are shown as dots. Of long data only the start and the last two bytes stay. */
    private static String shortHex(byte[] bytes, int visible) {
        boolean cut = bytes.length > MAX_HEX_BYTES;
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < bytes.length; i++) {
            if (cut && i == MAX_HEX_BYTES - 2) {
                sb.append("… ");
                i = bytes.length - 2;
            }
            sb.append(i < visible ? String.format("%02X ", bytes[i] & 0xFF) : "•• ");
        }
        return cut ? sb + "(" + bytes.length + " byte)" : sb.toString().trim();
    }

    /** Null when the line is not whole hex bytes, for example when JCIDE is still writing it. */
    private static byte[] hexToBytes(String hex) {
        String digits = hex.replaceAll("\\s", "");
        if (digits.length() % 2 != 0 || !digits.matches("[0-9A-Fa-f]*")) return null;
        byte[] bytes = new byte[digits.length() / 2];
        for (int i = 0; i < bytes.length; i++) {
            bytes[i] = (byte) Integer.parseInt(digits.substring(i * 2, i * 2 + 2), 16);
        }
        return bytes;
    }
}
