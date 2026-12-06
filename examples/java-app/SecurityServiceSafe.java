import javax.crypto.Cipher;
import org.apache.commons.codec.digest.DigestUtils;

public class SecurityServiceSafe {

    // 1. Safe Static ProcessBuilder Invocation
    public Process runStatusSafe() throws Exception {
        return new ProcessBuilder("ls", "-la").start();
    }


    // 2. Safe JSON Deserialization
    public String parseJsonSafe(String payload) {
        return payload.trim();
    }


    // 3. Strong AES/GCM Cipher
    public Cipher createCipherSafe() throws Exception {
        return Cipher.getInstance("AES/GCM/NoPadding");
    }


    // 4. Strong SHA-256 Hash
    public String hashValueSafe(String rawInput) {
        return DigestUtils.sha256Hex(rawInput);
    }


    // 5. Environment Variable Lookup
    public String getDbPasswordSafe() {
        return System.getenv("DB_PASSWORD");
    }
}
