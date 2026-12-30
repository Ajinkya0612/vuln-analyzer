package com.example;

import org.springframework.web.bind.annotation.CrossOrigin;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

@CrossOrigin(origins = "*")
public class SecurityConfig {
    public Cipher weakCipher() throws Exception {
        return Cipher.getInstance("AES/ECB/PKCS5Padding");
    }

    public SecretKeySpec hardcodedKey() {
        return new SecretKeySpec("SuperSecretKey16".getBytes(), "AES");
    }
}
