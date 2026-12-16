package bankwallet;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;

/**
 * Independent E-Wallet Applet (Co-branded Bank / EMV e-Purse) isolated by
 * Java Card Package-level Applet Firewall.
 * AID: A0 00 00 00 62 03 01 0C 07 01 | CLA: 0x80
 */
public class BankWalletApplet extends Applet {

    private final WalletPinCrypto pinCrypto;
    private final WalletLedgerStore ledgerStore;
    private final byte[] transientBuffer;

    protected BankWalletApplet() {
        pinCrypto = new WalletPinCrypto();
        ledgerStore = new WalletLedgerStore();
        transientBuffer = JCSystem.makeTransientByteArray(
                WalletConstants.TRANSIENT_BUFFER_SIZE, JCSystem.CLEAR_ON_DESELECT);

        register();
    }

    public static void install(byte[] bArray, short bOffset, byte bLength) {
        new BankWalletApplet();
    }

    public boolean select() {
        return true;
    }

    public void deselect() {
        pinCrypto.resetPinSession();
    }

    public void process(APDU apdu) {
        byte[] buffer = apdu.getBuffer();

        if (selectingApplet()) {
            buffer[0] = pinCrypto.getRemainingTriesForSelect();
            buffer[1] = pinCrypto.isAdminLocked() ? (byte) 0 : (byte) 1;
            apdu.setOutgoingAndSend((short) 0, (short) 2);
            return;
        }

        if (buffer[ISO7816.OFFSET_CLA] != WalletConstants.CLA_WALLET) {
            ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
        }

        byte ins = buffer[ISO7816.OFFSET_INS];
        switch (ins) {
            case WalletConstants.INS_VERIFY_PIN:
                pinCrypto.handleVerifyPin(apdu);
                break;
            case WalletConstants.INS_CHANGE_PIN:
                pinCrypto.requirePinValidated();
                pinCrypto.handleChangePin(apdu);
                break;
            case WalletConstants.INS_UNBLOCK_PUK:
                pinCrypto.handleUnblockByPuk(apdu);
                break;
            case WalletConstants.INS_GET_PUBLIC_KEY:
                pinCrypto.handleGetOrGenPublicKey(apdu);
                break;
            case WalletConstants.INS_PERSONALIZE:
                pinCrypto.handlePersonalize(apdu);
                break;
            case WalletConstants.INS_GET_CREDIT_CHALLENGE:
                pinCrypto.handleGetCreditChallenge(apdu);
                break;
            case WalletConstants.INS_GET_TX_LOG:
                pinCrypto.requirePinValidated();
                ledgerStore.handleGetTxLog(apdu);
                break;
            case WalletConstants.INS_WALLET_CREDIT:
                pinCrypto.requireTransactionAuthorized();
                ledgerStore.handleCredit(apdu, pinCrypto, transientBuffer);
                break;
            case WalletConstants.INS_WALLET_DEBIT:
                pinCrypto.requireTransactionAuthorized();
                ledgerStore.handleDebit(apdu, pinCrypto, transientBuffer);
                break;
            case WalletConstants.INS_WALLET_GET_BALANCE:
                pinCrypto.requirePinValidated();
                ledgerStore.handleGetBalance(apdu);
                break;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
