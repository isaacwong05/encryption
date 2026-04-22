# SecureVault

A Java-based file encryption application that uses AES-256 to encrypt and decrypt files.

## Features

- AES-256 encryption with CBC mode and PKCS5 padding
- PBKDF2 key derivation (65,536 iterations with HMAC-SHA256)
- Secure salt and IV generation using `SecureRandom`
- Operation logging with search and sort capabilities
- Menu-driven interface

## Usage

Compile and run:

```bash
javac main.java
java main
```

## Menu Options

1. **Encrypt a file** - Select a file and password to encrypt (output: `filename.ext.enc`)
2. **Decrypt a file** - Select an encrypted file and password to decrypt (output: `filename.ext`)
3. **View log** - Display all encryption/decryption operations
4. **Search log** - Search log entries by filename
5. **Sort log** - Sort log entries alphabetically by filename
6. **Exit** - Save log and quit

## Encrypted File Format

```
[16 bytes: salt] [16 bytes: IV] [encrypted data]
```

## Files

- `main.java` - Source code
- `vault_log.txt` - Persistent operation log
- `*.enc` - Encrypted files