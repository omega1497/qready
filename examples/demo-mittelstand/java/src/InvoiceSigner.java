import java.security.*;

public class InvoiceSigner {
    public byte[] sign(byte[] invoice, PrivateKey key) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        return md.digest(invoice);
    }
}
