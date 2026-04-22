//   [salt: 16 bytes] [IV: 16 bytes] [encrypted data: rest of file]
//
// =============================================================================

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.FileWriter;
import java.io.IOException;
import java.security.SecureRandom;
import java.security.spec.KeySpec;
import java.util.ArrayList;
import java.util.Scanner;
import javax.crypto.BadPaddingException; // thrown when wrong password is used
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec; // holds the password + salt + settings for PBKDF2
import javax.crypto.spec.SecretKeySpec; // wraps raw key bytes into a SecretKey object

class LogEntry {

    private String fileName;
    private String operation;
    private String timestamp;
    private long fileSize;

    public LogEntry(
        String fileName,
        String operation,
        String timestamp,
        long fileSize
    ) {
        this.fileName = fileName;
        this.operation = operation;
        this.timestamp = timestamp;
        this.fileSize = fileSize;
    }

    public String getFileName() {
        return fileName;
    }

    public String getOperation() {
        return operation;
    }

    public String getTimestamp() {
        return timestamp;
    }

    public long getFileSize() {
        return fileSize;
    }

    // e.g. "secret.txt,ENCRYPT,2025-06-15T14:30:00,1024"
    public String toCSV() {
        return fileName + "," + operation + "," + timestamp + "," + fileSize;
    }
}

// =============================================================================
// MAIN CLASS — SecureVault
// =============================================================================

public class main {

    private static ArrayList<LogEntry> log = new ArrayList<LogEntry>();

    public static void main(String[] args) {
        loadLog(); // check if there's a saved log file and load it
        runMenu(); // show the menu and let the user do stuff
        saveLog(); // when they quit, save the log to a file
    }

    public static void runMenu() {
        Scanner sc = new Scanner(System.in);

        boolean running = true;

        while (running) {
            System.out.println("");
            System.out.println("============================");
            System.out.println("     SECUREVAULT v1.0");
            System.out.println("============================");
            System.out.println("1. Encrypt a file");
            System.out.println("2. Decrypt a file");
            System.out.println("3. View log");
            System.out.println("4. Search log");
            System.out.println("5. Sort log");
            System.out.println("6. Exit");
            System.out.print("Choice: ");

            // (nextInt leaves a \n in the buffer which messes up the next nextLine call)
            String choice = sc.nextLine();

            if (choice.equals("1")) {
                encryptFile(sc); // go encrypt a file
            } else if (choice.equals("2")) {
                decryptFile(sc); // go decrypt a file
            } else if (choice.equals("3")) {
                displayLog(); // show all log entries
            } else if (choice.equals("4")) {
                searchLog(sc); // search log by filename
            } else if (choice.equals("5")) {
                sortLog(); // bubble sort the log
            } else if (choice.equals("6")) {
                running = false; // stops while loop
                System.out.println("Exiting...");
            } else {
                System.out.println("Invalid choice.");
            }
        }

        sc.close();
    }

    // we need to use the SAME salt during decryption to get the SAME key back,
    // so store the salt in the encrypted file.

    public static SecretKey deriveKey(String password, byte[] salt)
        throws Exception {
        SecretKeyFactory factory = SecretKeyFactory.getInstance(
            "PBKDF2WithHmacSHA256"
        );

        // im using AE256 for simplicity
        KeySpec spec = new PBEKeySpec(password.toCharArray(), salt, 65536, 256);
        byte[] keyBytes = factory.generateSecret(spec).getEncoded();
        return new SecretKeySpec(keyBytes, "AES");
    }

    // using securerandom because math.random is predictable and sucks
    public static byte[] generateSalt() {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        return salt;
    }

    // generates 16 random bytes to use as an IV for CBC mode
    // the IV makes sure encrypting the same file twice gives different results
    // 16 bytes because AES uses 16-byte (128-bit) blocks
    public static byte[] generateIv() {
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);
        return iv;
    }

    public static byte[] readFileBytes(String path) throws IOException {
        File file = new File(path);
        // cast int because array sizes are ints in java for some stupid reason
        byte[] data = new byte[(int) file.length()];

        FileInputStream fis = new FileInputStream(file);
        fis.read(data);
        fis.close();

        return data;
    }

    // creates the file if it doesn't exist, overwrites if it does
    public static void writeFileBytes(String path, byte[] data)
        throws IOException {
        FileOutputStream fos = new FileOutputStream(path);
        fos.write(data);
        fos.close();
    }

    public static void encryptFile(Scanner sc) {
        // ask which file to encrypt
        System.out.print("File to encrypt: ");
        String inputPath = sc.nextLine();

        // check the file actually exists before we try to read it
        File inputFile = new File(inputPath);
        if (inputFile.exists() == false) {
            System.out.println("File not found.");
            return; // bail out, go back to menu
        }

        // ask for a password — this will be turned into the encryption key
        System.out.print("Set a password: ");
        String password = sc.nextLine();

        // don't allow empty passwords
        if (password.length() == 0) {
            System.out.println("Password cannot be empty.");
            return;
        }

        try {
            // STEP 1: generate a random salt and IV
            // these are unique for every encryption — never reuse them
            byte[] salt = generateSalt();
            byte[] iv = generateIv();

            // STEP 2: derive the AES-256 key from the password + salt
            // this runs PBKDF2 with 65536 iterations of HMAC-SHA256
            SecretKey key = deriveKey(password, salt);

            // STEP 3: set up the cipher (the encryption engine)
            // "AES/CBC/PKCS5Padding" means:
            //   AES     = the encryption algorithm
            //   CBC     = cipher block chaining mode (each block depends on the last)
            //   PKCS5   = how to pad the last block if data isn't a multiple of 16 bytes
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");

            // tell the cipher we want to ENCRYPT, and give it the key and IV
            cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));

            // STEP 4: read the original file as raw bytes
            byte[] fileData = readFileBytes(inputPath);

            // STEP 5: encrypt the data
            // doFinal() does the actual encryption and adds PKCS5 padding
            byte[] encrypted = cipher.doFinal(fileData);

            // STEP 6: combine salt + IV + encrypted data into one big array
            // the output file will be 32 bytes longer than the encrypted data
            // (16 for salt + 16 for IV)
            byte[] output = new byte[32 + encrypted.length];

            // copy the salt into the first 16 bytes
            for (int i = 0; i < 16; i++) {
                output[i] = salt[i];
            }

            // copy the IV into bytes 16-31
            for (int i = 0; i < 16; i++) {
                output[16 + i] = iv[i];
            }

            // copy the encrypted data into bytes 32 onwards
            for (int i = 0; i < encrypted.length; i++) {
                output[32 + i] = encrypted[i];
            }

            // STEP 7: write everything to a new file with ".enc" extension
            String outputPath = inputPath + ".enc";
            writeFileBytes(outputPath, output);

            // STEP 8: log this operation
            String time = java.time.LocalDateTime.now().toString();
            log.add(new LogEntry(inputPath, "ENCRYPT", time, fileData.length));

            System.out.println("Encrypted -> " + outputPath);
        } catch (Exception e) {
            // something went wrong — print the error message
            System.out.println("Encryption failed: " + e.getMessage());
        }
    }

    // if they type the WRONG password, we get a DIFFERENT key, the decrypted data
    // is garbage, the PKCS5 padding won't be valid, and Java throws a
    // BadPaddingException. we catch that specifically to show "wrong password".

    public static void decryptFile(Scanner sc) {
        System.out.print("File to decrypt: ");
        String inputPath = sc.nextLine();

        // check it exists
        File inputFile = new File(inputPath);
        if (inputFile.exists() == false) {
            System.out.println("File not found.");
            return;
        }

        // ask for the password — must be the same one used during encryption
        System.out.print("Password: ");
        String password = sc.nextLine();

        try {
            byte[] fileData = readFileBytes(inputPath);
            // (16 salt + 16 IV + minimum 1b ciphertext)
            if (fileData.length < 33) {
                System.out.println("File too small to be encrypted.");
                return;
            }

            // this is the same salt that was generated during encryption
            byte[] salt = new byte[16];
            for (int i = 0; i < 16; i++) {
                salt[i] = fileData[i];
            }
            // STEP 2: extract IV from b16-31
            byte[] iv = new byte[16];
            for (int i = 0; i < 16; i++) {
                iv[i] = fileData[16 + i];
            }

            byte[] ciphertext = new byte[fileData.length - 32];
            for (int i = 0; i < ciphertext.length; i++) {
                ciphertext[i] = fileData[32 + i];
            }
            // if the password is correct, this produces the exact same key used to encrypt
            SecretKey key = deriveKey(password, salt);

            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(iv));

            // doFinal() reverses the encryption AND removes the PKCS5 padding
            // if the key is wrong, padding is grabage and throws BadPaddingException
            byte[] decrypted = cipher.doFinal(ciphertext);

            String outputPath = "";
            if (inputPath.endsWith(".enc")) {
                outputPath = inputPath.substring(0, inputPath.length() - 4);
            } else {
                // output dec for decrypted
                outputPath = inputPath + ".dec";
            }

            writeFileBytes(outputPath, decrypted);

            // log operation
            String time = java.time.LocalDateTime.now().toString();
            log.add(new LogEntry(inputPath, "DECRYPT", time, decrypted.length));

            System.out.println("Decrypted -> " + outputPath);
        } catch (BadPaddingException e) {
            // padding invalid - wrong password
            System.out.println("Wrong password or corrupted file.");
        } catch (Exception e) {
            // whatever erro
            System.out.println("Decryption failed: " + e.getMessage());
        }
    }

    public static void displayLog() {
        // sanity check if nothing to display
        if (log.size() == 0) {
            System.out.println("Log is empty.");
            return;
        }
        System.out.println("");
        System.out.println("--- Encryption Log ---");

        for (int i = 0; i < log.size(); i++) {
            LogEntry entry = log.get(i);
            System.out.println(
                (i + 1) +
                    ". " +
                    entry.getFileName() +
                    " | " +
                    entry.getOperation() +
                    " | " +
                    entry.getTimestamp() +
                    " | " +
                    entry.getFileSize() +
                    " bytes"
            );
        }

        System.out.println("Total: " + log.size());
    }

    public static void searchLog(Scanner sc) {
        if (log.size() == 0) {
            System.out.println("Log is empty.");
            return;
        }
        System.out.print("Search for filename: ");
        String target = sc.nextLine().toLowerCase(); // i like case insensitive searches
        boolean found = false;

        for (int i = 0; i < log.size(); i++) {
            String name = log.get(i).getFileName().toLowerCase();
            if (name.contains(target)) {
                LogEntry entry = log.get(i);
                System.out.println(
                    "  Found: " +
                        entry.getFileName() +
                        " | " +
                        entry.getOperation() +
                        " | " +
                        entry.getTimestamp()
                );
                found = true;
                // don't break here to find all matches, not just the first
            }
        }

        if (found == false) {
            System.out.println("No matches found.");
        }
    }

    public static void sortLog() {
        int n = log.size();
        if (n < 2) {
            System.out.println("Not enough entries to sort.");
            return;
        }

        for (int i = 0; i < n - 1; i++) {
            boolean swapped = false;

            for (int j = 0; j < n - 1 - i; j++) {
                // get the filenames of the two adjacent entries
                String nameA = log.get(j).getFileName();
                String nameB = log.get(j + 1).getFileName();

                if (nameA.compareToIgnoreCase(nameB) > 0) {
                    LogEntry temp = log.get(j);
                    log.set(j, log.get(j + 1));
                    log.set(j + 1, temp);

                    swapped = true;
                }
            }

            if (swapped == false) {
                break;
            }
        }

        System.out.println("Log sorted by filename.");
        displayLog();
    }

    public static void saveLog() {
        try {
            FileWriter fw = new FileWriter("vault_log.txt");

            // loop through every entry and write it as a CSV line
            for (int i = 0; i < log.size(); i++) {
                fw.write(log.get(i).toCSV() + "\n");
            }
            fw.close();
            System.out.println("Log saved.");
        } catch (IOException e) {
            System.out.println("Error saving log: " + e.getMessage());
        }
    }

    public static void loadLog() {
        File f = new File("vault_log.txt");
        if (f.exists() == false) {
            return;
        }
        try {
            BufferedReader br = new BufferedReader(new FileReader(f));
            String line;
            while ((line = br.readLine()) != null) {
                // split the CSV line by commas
                String[] parts = line.split(",", 4);
                if (parts.length == 4) {
                    String name = parts[0]; // fileName
                    String op = parts[1]; // operation
                    String time = parts[2]; // timestamp
                    long size = Long.parseLong(parts[3]); // fileSize (convert string to long)
                    LogEntry entry = new LogEntry(name, op, time, size);
                    log.add(entry);
                } else {
                    System.out.println("Invalid log entry: " + line);
                }
            }
            br.close();
            if (log.size() > 0) {
                System.out.println("Loaded " + log.size() + " log entries.");
            }
        } catch (IOException e) {
            System.out.println("Error loading log: " + e.getMessage());
        }
    }
}
