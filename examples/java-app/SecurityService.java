import java.io.InputStream;
import java.io.ObjectInputStream;
import javax.crypto.Cipher;
import org.apache.commons.codec.digest.DigestUtils;

public class SecurityService {

    // 1. Command Injection via Runtime.exec (SEC-INJ-003)
    public void runPingUnsafe(String host) throws Exception {
        Runtime.getRuntime().exec("ping -c 1 " + host);
    }


    // 2. Insecure Java Deserialization (SEC-INJ-006)
    public Object deserializeUserUnsafe(InputStream stream) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(stream);
        return ois.readObject();
    }


    // 3. Weak DES/ECB Cipher (SEC-CRYPTO-002)
    public Cipher createCipherUnsafe() throws Exception {
        return Cipher.getInstance("DES/ECB/PKCS5Padding");
    }


    // 4. Weak MD5 Hash (SEC-CRYPTO-001)
    public String hashValueUnsafe(String rawInput) {
        return DigestUtils.md5Hex(rawInput);
    }


    // 5. Hardcoded DB Password (SEC-SEC-001)
    public String getDbPasswordUnsafe() {
        String db_password = "prod_java_secret_88";
        return db_password;
    }
}
