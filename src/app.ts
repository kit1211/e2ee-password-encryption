/**
 * E2EE Demo Application
 * แสดง flow การทำงานทั้งหมดของ E2EE password encryption
 */

import { $ } from "bun";
import { encryptPinForAM } from "./lib/crypto";

interface SessionData {
    e2eeSid: string;
    pubKey: string;
    serverRandom: string;
    oaepHashAlgo: string;
    privateKey: string;
}

/**
 * แปลง hex string เป็น Uint8Array
 */
function hexToBytes(hex: string): Uint8Array {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < hex.length; i += 2) {
        bytes[i / 2] = parseInt(hex.substring(i, i + 2), 16);
    }
    return bytes;
}

/**
 * แปลง base64 string เป็น ArrayBuffer
 */
function base64ToArrayBuffer(base64: string): ArrayBuffer {
    const binaryString = atob(base64);
    const bytes = new Uint8Array(binaryString.length);
    for (let i = 0; i < binaryString.length; i++) {
        bytes[i] = binaryString.charCodeAt(i);
    }
    return bytes.buffer;
}

/**
 * Import private key from base64 PKCS8 format
 */
async function importPrivateKey(privateKeyBase64: string): Promise<CryptoKey> {
    const privateKeyBuffer = base64ToArrayBuffer(privateKeyBase64);

    return await crypto.subtle.importKey(
        "pkcs8",
        privateKeyBuffer,
        {
            name: "RSA-OAEP",
            hash: "SHA-256",
        },
        true,
        ["decrypt"]
    );
}

/**
 * Decrypt RSA-OAEP encrypted data
 */
async function decryptOAEP(
    encryptedHex: string,
    labelHex: string,
    privateKey: CryptoKey
): Promise<Uint8Array> {
    const encryptedBytes = hexToBytes(encryptedHex);
    const labelBytes = hexToBytes(labelHex);

    // Ensure we have proper ArrayBuffer for Web Crypto API
    const labelBuffer = labelBytes.buffer.slice(labelBytes.byteOffset, labelBytes.byteOffset + labelBytes.byteLength) as ArrayBuffer;
    const encryptedBuffer = encryptedBytes.buffer.slice(encryptedBytes.byteOffset, encryptedBytes.byteOffset + encryptedBytes.byteLength) as ArrayBuffer;

    const decrypted = await crypto.subtle.decrypt(
        {
            name: "RSA-OAEP",
            label: labelBuffer,
        },
        privateKey,
        encryptedBuffer
    );

    return new Uint8Array(decrypted);
}

/**
 * Extract password from decrypted message
 */
function extractPassword(
    decrypted: Uint8Array,
    expectedServerRandom: string
): string {
    // Check message format
    if (decrypted[0] !== 0x01) {
        throw new Error(`Invalid message format`);
    }

    // Extract components
    const serverRandomLength = 32;
    const pinBlockEnd = decrypted.length - serverRandomLength;
    const pinBlock = decrypted.slice(1, pinBlockEnd);
    const serverRandomBytes = decrypted.slice(pinBlockEnd);

    // Verify server random
    const receivedServerRandom = Array.from(serverRandomBytes)
        .map((b) => b!.toString(16).padStart(2, "0"))
        .join("");

    if (receivedServerRandom !== expectedServerRandom) {
        throw new Error("Server random mismatch!");
    }

    // Parse PIN block
    if (pinBlock[0] !== 0xc1) {
        throw new Error(`Invalid PIN block header`);
    }

    const pinLength = pinBlock[1]!;
    const pinBytes = pinBlock.slice(2, 2 + pinLength);

    return new TextDecoder().decode(pinBytes);
}

/**
 * Print section header
 */
function printSection(title: string): void {
    console.log("\n" + "=".repeat(70));
    console.log(`  ${title}`);
    console.log("=".repeat(70));
}

/**
 * Main demo function
 */
async function demo(): Promise<void> {
    const testPassword = "mySecretPassword123";

    console.log("\n");
    console.log("╔══════════════════════════════════════════════════════════════════════╗");
    console.log("║                                                                      ║");
    console.log("║               🔐 E2EE Password Encryption Demo 🔐                   ║");
    console.log("║                                                                      ║");
    console.log("╚══════════════════════════════════════════════════════════════════════╝");

    try {
        // =====================================================================
        // Step 1: Pre-Authentication (Generate RSA keys and session)
        // =====================================================================
        printSection("STEP 1: PRE-AUTHENTICATION (Server)");
        console.log("📝 กำลัง generate RSA keypair และ session data...\n");

        await $`bun src/preAuth.ts`;

        // Load session
        const sessionFile = Bun.file("session.json");
        const session: SessionData = await sessionFile.json();

        console.log("\n✅ Pre-authentication complete!");
        console.log(`   Session ID: ${session.e2eeSid}`);
        console.log(`   Public Key: ${session.pubKey.substring(0, 60)}...`);
        console.log(`   Server Random: ${session.serverRandom.substring(0, 40)}...`);

        // =====================================================================
        // Step 2: Client-side Encryption
        // =====================================================================
        printSection("STEP 2: CLIENT-SIDE ENCRYPTION");
        console.log(`📝 กำลัง encrypt password: "${testPassword}"\n`);

        // Encrypt using E2EE crypto library
        const encryptedPassword = encryptPinForAM(
            session.e2eeSid,
            session.pubKey,
            session.serverRandom,
            testPassword,
            session.oaepHashAlgo
        );

        console.log("\n✅ Encryption complete!");
        console.log(`   Encrypted Password (first 80 chars):`);
        console.log(`   ${encryptedPassword.substring(0, 80)}...`);
        console.log(`   Total length: ${encryptedPassword.length} characters`);

        // =====================================================================
        // Step 3: Server-side Decryption and Verification
        // =====================================================================
        printSection("STEP 3: SERVER-SIDE DECRYPTION & VERIFICATION");
        console.log("📝 กำลัง decrypt และ verify password...\n");

        // Parse encrypted password
        const parts = encryptedPassword.split(",");
        const e2eeSid = parts[0]!;
        const [label, encryptedHex] = parts[1]!.split(":");

        console.log(`   📦 Parsing encrypted data:`);
        console.log(`      E2EE Session ID: ${e2eeSid}`);
        console.log(`      Label: ${label!.substring(0, 32)}...`);
        console.log(`      Encrypted hex: ${encryptedHex!.substring(0, 40)}...`);

        // Import private key
        console.log("\n   🔑 Importing private key...");
        const privateKey = await importPrivateKey(session.privateKey);
        console.log("   ✅ Private key imported");

        // Decrypt
        console.log("\n   🔓 Decrypting with RSA-OAEP...");
        const decrypted = await decryptOAEP(encryptedHex!, label!, privateKey);
        console.log(`   ✅ Decrypted ${decrypted.length} bytes`);

        // Extract and verify
        console.log("\n   📝 Extracting password from PIN block...");
        const decryptedPassword = extractPassword(decrypted, session.serverRandom);
        console.log("   ✅ Password extracted and server random verified");

        // =====================================================================
        // Step 4: Verification Result
        // =====================================================================
        printSection("STEP 4: VERIFICATION RESULT");

        console.log(`\n   🔐 Original Password:  "${testPassword}"`);
        console.log(`   🔓 Decrypted Password: "${decryptedPassword}"`);

        if (testPassword === decryptedPassword) {
            console.log("\n   ✅ ✅ ✅  PASSWORD MATCH!  ✅ ✅ ✅");
            console.log("\n   🎉 E2EE encryption/decryption verified successfully!");
        } else {
            console.log("\n   ❌ ❌ ❌  PASSWORD MISMATCH!  ❌ ❌ ❌");
            throw new Error("Password verification failed!");
        }

        // =====================================================================
        // Summary
        // =====================================================================
        printSection("SUMMARY");

        console.log("\n   ✨ E2EE Flow Complete:");
        console.log("      1️⃣  Server generated RSA keypair");
        console.log("      2️⃣  Client encrypted password with public key");
        console.log("      3️⃣  Server decrypted with private key");
        console.log("      4️⃣  Password verified successfully!");

        console.log("\n   📁 Files created:");
        console.log("      • session.json - Contains session data");

        console.log("\n   💡 Try it yourself:");
        console.log("      1. bun src/preAuth.ts");
        console.log('      2. bun src/encryptClient.ts "yourpassword"');
        console.log('      3. bun src/verifyServer.ts "<encrypted_password>"');

        console.log("\n");
        console.log("╔══════════════════════════════════════════════════════════════════════╗");
        console.log("║                     ✅ Demo Complete! ✅                            ║");
        console.log("╚══════════════════════════════════════════════════════════════════════╝");
        console.log("\n");
    } catch (error) {
        console.error("\n❌ Demo failed:", error);
        process.exit(1);
    }
}

// Run demo
demo();

