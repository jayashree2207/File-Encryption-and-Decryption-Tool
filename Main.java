import javax.crypto.Cipher;
import javax.crypto.CipherInputStream;
import javax.crypto.CipherOutputStream;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import javax.crypto.spec.IvParameterSpec;

import java.io.*;
import java.security.SecureRandom;
import java.security.spec.KeySpec;
import java.util.Scanner;

public class FileEncryptionTool {

    // AES settings
    private static final String ALGORITHM = "AES/CBC/PKCS5Padding";
    private static final int KEY_SIZE = 128; // Can also use 192 or 256 if JDK supports

    /**
     * Generate SecretKey from password using PBKDF2 (secure password-based key derivation).
     */
    private static SecretKey getKeyFromPassword(String password, byte[] salt) throws Exception {
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        KeySpec spec = new PBEKeySpec(password.toCharArray(), salt, 65536, KEY_SIZE);
        SecretKey secret = new SecretKeySpec(factory.generateSecret(spec).getEncoded(), "AES");
        return secret;
    }

    /**
     * Encrypt a file with AES.
     */
    public static void encryptFile(String inputFile, String outputFile, String password) {
        try {
            // Generate random salt & IV
            byte[] salt = new byte[16];
            byte[] iv = new byte[16];
            SecureRandom random = new SecureRandom();
            random.nextBytes(salt);
            random.nextBytes(iv);

            SecretKey key = getKeyFromPassword(password, salt);

            Cipher cipher = Cipher.getInstance(ALGORITHM);
            cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));

            try (FileOutputStream fos = new FileOutputStream(outputFile);
                 DataOutputStream dos = new DataOutputStream(fos);
                 FileInputStream fis = new FileInputStream(inputFile);
                 CipherOutputStream cos = new CipherOutputStream(fos, cipher)) {

                // Save salt and IV at start of encrypted file
                dos.writeInt(salt.length);
                dos.write(salt);
                dos.writeInt(iv.length);
                dos.write(iv);

                // Copy file content
                byte[] buffer = new byte[1024];
                int bytesRead;
                while ((bytesRead = fis.read(buffer)) != -1) {
                    cos.write(buffer, 0, bytesRead);
                }
                cos.flush();
            }
            System.out.println("✅ File encrypted successfully: " + outputFile);
        } catch (Exception e) {
            System.err.println("❌ Error while encrypting: " + e.getMessage());
        }
    }

    /**
     * Decrypt a file with AES.
     */
    public static void decryptFile(String inputFile, String outputFile, String password) {
        try (FileInputStream fis = new FileInputStream(inputFile);
