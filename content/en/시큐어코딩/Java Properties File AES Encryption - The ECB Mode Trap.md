---
title: "Java Properties File AES Encryption — The ECB Mode Trap"
description: "This post explains the problems with the common AES/ECB and hardcoded-key pattern in Java configuration file encryption, and covers how to fix it with AES-GCM, a random IV, and external key management."
tags:
  - AES
  - Encryption
  - Secure Coding
  - Java
  - Vulnerability
---

> [!summary] ⏱️ 5-Second Key Summary
> - **One-line analogy**: Using a hardcoded key in source code with `AES/ECB/PKCS5Padding` is like **covering the original picture with a translucent mosaic tile (ECB mode) that still shows its outline, and then taping the safe key (the hardcoded key) right next to it with Scotch tape**.
> - **Core principle**: ECB mode encrypts each 16-byte block independently without an IV (initialization vector), so it has the deterministic flaw that **the same plaintext block always produces the exact same ciphertext block**, and it has no integrity check (MAC/Tag) at all to prevent tampering.
> - **Core defense points**: Switch the encryption mode to the authenticated encryption (AEAD) mode **`AES/GCM/NoPadding`**, generate a **new 12-byte random IV (nonce) with `SecureRandom` for every encryption** and prepend it to the ciphertext for storage, and completely separate the symmetric key from the code, injecting it from **environment variables, the OS keychain, or KMS/Vault**.

The pattern of encrypting DB connection info or API keys with AES instead of leaving them in plaintext in configuration files (`properties`) is one I see often in source code assessments. Yet a large share of them use `AES/ECB/PKCS5Padding` (or `AES`, the default when the mode is omitted) as-is. The code runs without errors, but from an assessor's standpoint it is **a dangerous implementation that only creates the illusion (obfuscation) of being "encrypted"**. In practice, ECB mode alone is almost never the only problem; **the habit of nailing the symmetric key into the source code as a constant** always comes as a set. This post dissects the commonly used vulnerable implementation as-is, and walks through why it is dangerous, how it is broken, and how to fix it with the industry-standard `AES/GCM/NoPadding`.

```mermaid
flowchart TD
    subgraph Vuln["❌ Common vulnerable implementation (AES/ECB + hardcoded key)"]
        direction LR
        V1["Plaintext config values<br/>(database.ip=...)"] --> V2["Fixed hardcoded key<br/>(KEY = '1234567890123456')"]
        V2 --> V3["AES/ECB/PKCS5Padding<br/>(no IV · no integrity tag)"]
        V3 --> V4["⚠️ Result: identical blocks produce identical ciphertext, exposed<br/>+ .class decompiled → plaintext decryption instantly"]
    end

    subgraph Safe["✅ Safe standard implementation (AES/GCM + external key management)"]
        direction LR
        S1["Plaintext config values + a new<br/>SecureRandom 12-byte IV every time"] --> S2["Externally injected symmetric key<br/>(KMS / Vault / environment variable)"]
        S2 --> S3["AES/GCM/NoPadding<br/>(AEAD: confidentiality + 128-bit authentication tag)"]
        S3 --> S4["🛡️ Result: different ciphertext every time<br/>+ tampering detected instantly + decompile resistance"]
    end
    Vuln ~~~ Safe
```

---

## Vulnerable vs. Safe Implementation at a Glance

| Comparison item | ❌ Vulnerable implementation (`AES/ECB/PKCS5Padding`) | ✅ Safe implementation (`AES/GCM/NoPadding`) |
|---|---|---|
| **One-line analogy** | Wallpaper tiles where the same pattern is always painted the same color + a key taped next to the door | A safe that mixes in random numbers every time and even applies a seal sticker (Tag) + an external vault key |
| **Java `Cipher` transformation string** | `"AES"` or `"AES/ECB/PKCS5Padding"` | **`"AES/GCM/NoPadding"`** |
| **IV (initialization vector / nonce)** | **Not used** (the same plaintext always produces a 100% identical ciphertext output) | **A new 12-byte (96-bit) value generated with `SecureRandom` for every encryption** |
| **Pattern hiding (semantic security)** | **Weak** (repeating patterns and structure at the 16-byte block level are exposed as-is) | **Safe** (block patterns fully hidden by counter-based stream encryption) |
| **Integrity check (tamper detection)** | **None** (even if an attacker cuts, pastes, or swaps ciphertext blocks, decryption has no way to know) | **Built-in (AEAD)** (if the 128-bit authentication tag verification fails, an `AEADBadTagException` is thrown and the data is rejected immediately) |
| **Symmetric key storage location** | Hardcoded as a string constant in source code (`private static final String KEY = ...`) | **Separated outside the code: AWS KMS, HashiCorp Vault, runtime environment variables, OS keychain**, etc. |
| **Explicit string encoding** | `getBytes()` (relies on the OS default encoding, risking breakage per environment) | Explicit `StandardCharsets.UTF_8` |

---

## 1. The Common Vulnerable Implementation

**💡 One-line analogy**: It's like installing a digital door lock (`AES`) on the front door, but using **an old model (`ECB`) whose key impressions anyone can see**, and **sticking a post-it note with the password (`KEY = "1234567890123456"`) right above the door lock**.

### 1.1 Vulnerable encryption code (`AESEncryption.java`)

This is a typical example copied from various blogs and old utility classes.

```java
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.util.Base64;

public class AESEncryption {

    public static String encrypt(String plainText, String key) throws Exception {
        // [Vulnerability 1] getBytes() with unspecified encoding and use of a hardcoded plaintext string key
        SecretKeySpec secretKey = new SecretKeySpec(key.getBytes(), "AES");
        // [Vulnerability 2] ECB mode, which has no IV and exposes block patterns as-is
        // Note: even writing just Cipher.getInstance("AES") behaves as AES/ECB/PKCS5Padding, the SunJCE default!
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, secretKey);
        byte[] encryptedBytes = cipher.doFinal(plainText.getBytes());
        return Base64.getEncoder().encodeToString(encryptedBytes);
    }

    public static void main(String[] args) throws Exception {
        String key = "1234567890123456"; // [Vulnerability 3] 16-byte key hardcoded in the source
        String plainText = "database.ip=192.168.1.100\napi.url=http://example.com/api";

        String encryptedText = encrypt(plainText, key);
        System.out.println("Encrypted Text: " + encryptedText);
    }
}
```

The ciphertext string generated by the code above is stored in an `encrypted.properties` file.

### 1.2 Vulnerable decryption code (`SecureProperties.java`)

This code reads `encrypted.properties` at application startup and decrypts it.

```java
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.util.Base64;
import java.io.InputStream;
import java.util.Properties;

public class SecureProperties {

    // [Critical flaw] A key exposed as-is within one second when the compiled .class / .jar is decompiled
    private static final String KEY = "1234567890123456"; // 16-byte secret key

    public static void main(String[] args) throws Exception {
        Properties properties = new Properties();
        InputStream input = SecureProperties.class.getClassLoader()
                .getResourceAsStream("encrypted.properties");

        if (input == null) {
            System.out.println("Sorry, unable to find encrypted.properties");
            return;
        }

        byte[] encryptedBytes = input.readAllBytes();
        String decryptedContent = decrypt(new String(encryptedBytes), KEY);
        properties.load(new java.io.StringReader(decryptedContent));

        System.out.println("Database IP: " + properties.getProperty("database.ip"));
        System.out.println("API URL: " + properties.getProperty("api.url"));
    }

    public static String decrypt(String encryptedText, String key) throws Exception {
        SecretKeySpec secretKey = new SecretKeySpec(key.getBytes(), "AES");
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, secretKey);
        byte[] decryptedBytes = cipher.doFinal(Base64.getDecoder().decode(encryptedText));
        return new String(decryptedBytes);
    }
}
```

### Checkpoints
- Are you using not only `"AES/ECB/PKCS5Padding"` in the code but also **`Cipher.getInstance("AES")` with the mode omitted** (the Java JCE default is `ECB`)?
- Is the symmetric key **hardcoded** in the form `private static final String KEY = ...` inside the decryption class or the config loader?
- References: [Java Standard Algorithm Names — Cipher](https://docs.oracle.com/en/java/javase/17/docs/specs/security/standard-names.html#cipher-algorithm-names), [OWASP Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)

---

## 2. Why This Implementation Is Dangerous (3 Structural Flaws)

**💡 One-line analogy**: It's like claiming to cover the original picture (the plaintext) on the wallpaper while **painting tiles with the same pattern only with the same color paint (ECB mode)** — even without knowing the secret of the paint colors, **the outline of the original picture (the penguin shape) is fully visible from afar**.

```mermaid
flowchart TD
    subgraph ECB["⚠️ ECB mode: independent encryption per 16-byte block (pattern exposure)"]
        P1["Plaintext block 1 (16B)<br/>'server.host.ip='"] --> E1["AES encryption (same key K)"] --> C1["Ciphertext block 1<br/>0x8A9F... (always identical!)"]
        P2["Plaintext block 2 (16B)<br/>'server.host.ip='"] --> E2["AES encryption (same key K)"] --> C2["Ciphertext block 2<br/>0x8A9F... (100% match!)"]
    end
```

### 2.1 Flaw ①: ECB mode — "the same plaintext block always produces the same ciphertext block"
- **The limit of 16-byte independent encryption**: AES splits data into 16-byte (128-bit) blocks. The **ECB (Electronic Codebook)** mode encrypts each block completely independently, with no connection to the blocks before or after it.
- **The tile-wallpaper ECB penguin phenomenon**: If two 16-byte plaintext blocks are the same, their 16-byte ciphertext blocks are always identical too. In config files with repeating prefixes or structure like `database.ip=`, `api.url=`, spaces, or newlines, structural information leaks as-is just from looking at the ciphertext: **which position repeats the same value, and where the block boundaries are**.
- **Block cut-and-paste (block shuffling/replay) vulnerability**: With no integrity check (MAC) and blocks independent of each other, an attacker can reorder ciphertext blocks or copy in 16-byte ciphertext blocks from another config, and tampered config values can be loaded without a decryption error.

### 2.2 Flaw ②: Deterministic encryption due to the missing IV (initialization vector)
- ECB structurally does not use an IV (Initialization Vector) at all. So encrypting the same plaintext with the same key produces **the exact same ciphertext all one hundred times you run it**.
- When an attacker knows a candidate set of specific config values (e.g., an internal IP range or `true`/`false` flags), they are fully exposed to a **dictionary attack / known-plaintext comparison** that guesses the original by simply comparing ciphertexts.

### 2.3 Flaw ③: The hardcoded 16-byte key — the main culprit that reduces encryption to mere 'obfuscation'
- Nailing the key into the source code like `"1234567890123456"` means that **the moment you open the compiled `.class`, `.jar`, `.war`, or Android `.apk` file with a decompiler like `jadx`, `CFR`, or `Ghidra`, it is extracted as a plaintext string within seconds**.
- No matter how mathematically secure the encryption algorithm itself is (AES-128/256), **if the decryption key is distributed inside the file, it is not encryption but mere obfuscation**.

### Checkpoints
- Does the encrypted config value **produce the same ciphertext every time for the same plaintext input (deterministic behavior)**?
- When an attacker **substitutes or tampers with only some blocks of the ciphertext**, is there an integrity check mechanism (Tag/HMAC) that **throws an exception at the decryption stage and blocks it**?
- In a situation where only the application deployment package (`.jar`/`.war`/`.apk`) is stolen, is it a structure where the attacker can **decrypt the config file alone, without any external KMS or runtime secret**?

---

## 3. The Kill Chain Leading to a Real-World Attack Scenario

**💡 One-line analogy**: This is a scenario where a thief who stole a safe uses the key taped to the side of the safe (decompiling `SecureProperties.class`) to open the safe door (`encrypted.properties`), gets the **master account for the headquarters basement server room (DB/API credentials)** written inside, and takes over the entire internal network.

```mermaid
flowchart LR
    Step1["① Obtain the deployment file and decompile<br/>(analyze .jar/.class with jadx / Ghidra)"] --> Step2["② Extract the hardcoded AES key<br/>(KEY = '1234567890123456')"]
    Step2 --> Step3["③ Steal encrypted.properties<br/>(deployment image · Git history · backups · LFI)"]
    Step3 --> Step4["④ Decrypt to plaintext instantly<br/>(obtain DB IP · account · API secret)"]
    Step4 --> Step5["⑤ Intrude directly into internal DB/API<br/>(pivot through the internal network · data exfiltration)"]
```

### Why are 'weak mode (ECB)' and 'hardcoded key' always found as a set?
1. **Combined initial penetration point**: The attacker obtains the `.jar` build file and `encrypted.properties` together through web vulnerabilities (LFI/path traversal), misconfigured CI/CD artifact repositories, container image registries, or Git commit history leaks.
2. **Complete neutralization of encryption**: If the key is hardcoded in the source, the game is already over at steps ①→②, before even debating ECB vs. GCM. The reason these two flaws always come bundled in real-world assessments is that people copy tutorial code hastily thrown together without designing a key management architecture at first — "just hide the file so it can't be read" — and paste it in.
3. **Fatal in client-side distribution**: Especially if you put DB or cloud credentials in this structure inside a mobile app (APK/IPA) or a desktop Java client distributed to customer PCs, every user becomes a potential internal-network intruder.

### Checkpoints
- When a Git repository or build artifact (`.jar`/container image) leaks, is **config file decryption completed with only information inside the source/binary**?
- Are you encrypting server-side DB connection info or master API keys and putting them into client-side distribution artifacts (mobile apps, desktop agents)?

---

## 4. Here's How to Fix It — `AES/GCM/NoPadding` + Random IV + External Key Separation

**💡 One-line analogy**: It's a structure where, every time you encrypt, you roll the dice and **prepend a new one-time random number sheet (12-byte random IV)**, fill in a **tamper-proof lead seal (128-bit GCM authentication tag)** that sounds an alarm immediately if anyone touches a single character, and **receive the safe key only at runtime from a security vault outside the building (KMS/Vault/environment variable)**.

### 4.1 Full safe encryption and decryption implementation (`AESGcmPropertyCrypto.java`)

The keys are: **① use the AEAD mode (`AES/GCM/NoPadding`)**, **② generate a new 12-byte IV with `SecureRandom` for every encryption and prepend it to the ciphertext (`[IV 12B] + [Ciphertext + Tag]`)**, **③ at decryption, cut the IV from the first 12 bytes and verify/decrypt**, and **④ inject the key from outside the code (environment variable, KMS, etc.)**.

```java
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

public class AESGcmPropertyCrypto {

    private static final String ALGORITHM = "AES";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int IV_LENGTH_BYTES = 12;   // NIST-recommended GCM standard nonce (IV) length (96-bit)
    private static final int TAG_LENGTH_BITS = 128;  // AEAD integrity authentication tag length (128-bit)
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    /**
     * Encrypts plaintext with AES-GCM and returns [12-byte IV + ciphertext (including the authentication tag)] as Base64.
     */
    public static String encrypt(String plainText, SecretKey key) throws Exception {
        byte[] iv = new byte[IV_LENGTH_BYTES];
        SECURE_RANDOM.nextBytes(iv); // Generate a new random IV on every call (never reuse an IV with the same key!)

        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        GCMParameterSpec parameterSpec = new GCMParameterSpec(TAG_LENGTH_BITS, iv);
        cipher.init(Cipher.ENCRYPT_MODE, key, parameterSpec);

        byte[] cipherTextWithTag = cipher.doFinal(plainText.getBytes(StandardCharsets.UTF_8));

        // Prepend the IV (12B) to the front of the ciphertext and serialize them together so the same IV can be used at decryption
        ByteBuffer byteBuffer = ByteBuffer.allocate(iv.length + cipherTextWithTag.length);
        byteBuffer.put(iv);
        byteBuffer.put(cipherTextWithTag);
        return Base64.getEncoder().encodeToString(byteBuffer.array());
    }

    /**
     * Separates the first 12 bytes (IV) from the Base64 string, then decrypts while verifying the integrity tag.
     * If even 1 bit of the ciphertext or IV is tampered with, an AEADBadTagException is thrown.
     */
    public static String decrypt(String base64Payload, SecretKey key) throws Exception {
        byte[] decoded = Base64.getDecoder().decode(base64Payload);
        if (decoded.length < IV_LENGTH_BYTES + (TAG_LENGTH_BITS / 8)) {
            throw new IllegalArgumentException("Invalid ciphertext length.");
        }

        ByteBuffer byteBuffer = ByteBuffer.wrap(decoded);
        byte[] iv = new byte[IV_LENGTH_BYTES];
        byteBuffer.get(iv); // Extract the IV from the first 12 bytes

        byte[] cipherTextWithTag = new byte[byteBuffer.remaining()];
        byteBuffer.get(cipherTextWithTag); // Extract the remaining ciphertext + 16-byte GCM tag

        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        GCMParameterSpec parameterSpec = new GCMParameterSpec(TAG_LENGTH_BITS, iv);
        cipher.init(Cipher.DECRYPT_MODE, key, parameterSpec);

        byte[] plainBytes = cipher.doFinal(cipherTextWithTag);
        return new String(plainBytes, StandardCharsets.UTF_8);
    }

    /**
     * The symmetric key is never hardcoded in code; it is injected from KMS, Vault, or a runtime environment variable (a Base64-encoded 256-bit key).
     */
    public static SecretKey loadKeyFromEnv(String envVarName) {
        String base64Key = System.getenv(envVarName);
        if (base64Key == null || base64Key.isBlank()) {
            throw new IllegalStateException("Required encryption key environment variable is not set: " + envVarName);
        }
        byte[] keyBytes = Base64.getDecoder().decode(base64Key);
        if (keyBytes.length != 16 && keyBytes.length != 24 && keyBytes.length != 32) {
            throw new IllegalArgumentException("The AES key length must be 128/192/256 bits (16/24/32 bytes).");
        }
        return new SecretKeySpec(keyBytes, ALGORITHM);
    }
}
```

### 4.2 Why is this change safe? (4 core defense principles)
1. **Confidentiality + integrity guaranteed together with AEAD (`AES/GCM/NoPadding`)**:
   - GCM (Galois/Counter Mode) is an **AEAD (Authenticated Encryption with Associated Data)** scheme that encrypts the data while simultaneously generating a **128-bit authentication tag** and appending it to the end of the ciphertext.
   - With ECB or plain CBC mode, it is hard to tell at decryption time whether an attacker tampered with the ciphertext (e.g., a padding oracle attack or block substitution), but GCM throws an `AEADBadTagException` immediately when tag verification fails at decryption and returns no plaintext at all.
2. **A 12-byte IV (nonce) drawn with `SecureRandom` for every encryption**:
   - Using a new random IV every time means that even encrypting the same `"database.ip=192.168.1.100"` ten times produces **ten completely different ciphertexts**. ECB's block pattern exposure and dictionary attacks are blocked at the source.
   - *⚠️ Absolute warning*: **Reusing the same IV (nonce) twice with the same symmetric key (nonce reuse) mathematically and completely breaks GCM's confidentiality and authentication key.** So don't use a fixed constant IV; you must generate a new one with `SecureRandom` for every encryption and prepend it to the ciphertext for storage.
3. **Key separation outside the code (external key management)**:
   - Remove the symmetric key completely from source code and Git repositories, and design it so it is injected into memory only at runtime through **AWS KMS / GCP KMS / Azure Key Vault, HashiCorp Vault, Kubernetes Secrets, or OS/runtime environment variables**.
   - This way, even if an attacker steals and decompiles the `.jar` file or the Git source code, they cannot decrypt `encrypted.properties` because they have no key.
4. **A more fundamental architectural alternative (remove secrets from the deployment file)**:
   - If possible, the safest structure is to not put sensitive config values (DB passwords, API keys) into the application build artifact (`properties` file) for distribution in the first place, but to have the container orchestrator or cloud secret manager inject them directly into the runtime environment.

### Checkpoints
- Are you using `Cipher.getInstance("AES/GCM/NoPadding")` and `GCMParameterSpec(128, iv)` to **secure confidentiality and integrity (tamper detection) at the same time**?
- Are you generating a **new 12-byte IV with `SecureRandom` for every encryption** instead of using a fixed IV, and passing/storing it together with the ciphertext?
- Are you separating the symmetric key so it is not hardcoded anywhere in the source code or config files, and is injected from **KMS, Vault, or runtime secrets**?
- When converting between strings and byte arrays, are you **explicitly specifying `StandardCharsets.UTF_8`** instead of relying on the platform default?
- References: [NIST SP 800-38D — Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM)](https://csrc.nist.gov/pubs/sp/800/38/d/final), [OWASP Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)

---

## Wrap-up

Code that combines `AES/ECB/PKCS5Padding` with a hardcoded symmetric key is nothing but **"plaintext that looks encrypted"**.
1. The mode must be switched to the authenticated encryption mode **`AES/GCM/NoPadding`**,
2. Use a **12-byte IV generated with `SecureRandom` for every encryption** to prevent pattern exposure,
3. Completely separate the symmetric key outside the source code into **environment variables, the OS keychain, or KMS/Vault**.
Only when these three are observed does configuration file encryption actually exert defensive power against real attackers.
