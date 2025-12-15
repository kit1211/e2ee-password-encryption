/**
 * Encrypt Client Script
 * Encrypt password ด้วย ame2eea.js (simulating client-side encryption)
 */

import { encryptPinForAM } from "./lib/crypto";

interface SessionData {
    e2eeSid: string;
    pubKey: string;
    serverRandom: string;
    oaepHashAlgo: string;
    privateKey: string;
}

/**
 * Load session data from file
 */
async function loadSession(): Promise<SessionData> {
    const file = Bun.file("session.json");
    if (!(await file.exists())) {
        throw new Error("session.json not found. Please run 'bun src/preAuth.ts' first.");
    }
    return await file.json();
}

/**
 * Encrypt password using ame2eea
 */
function encryptPassword(
    password: string,
    e2eeSid: string,
    pubKey: string,
    serverRandom: string,
    oaepHashAlgo: string
): string {
    console.log("🔒 กำลัง encrypt password...");
    console.log(`   Password: ${"*".repeat(password.length)}`);
    console.log(`   E2EE SID: ${e2eeSid}`);
    console.log(`   Public Key: ${pubKey.substring(0, 50)}...`);
    console.log(`   Server Random: ${serverRandom.substring(0, 32)}...`);
    console.log(`   Hash Algorithm: ${oaepHashAlgo}`);

    // Check password length (RSA-2048 can encrypt up to ~214 bytes with OAEP-SHA256)
    // PIN block adds overhead, so practical limit is lower
    const maxPasswordLength = 180; // Safe limit for RSA-2048 with OAEP
    if (password.length > maxPasswordLength) {
        console.error(`❌ Error: Password is too long (${password.length} characters)`);
        console.error(`   Maximum allowed: ${maxPasswordLength} characters`);
        throw new Error(`Password exceeds maximum length of ${maxPasswordLength} characters`);
    }

    try {
        const encryptedPassword = encryptPinForAM(
            e2eeSid,
            pubKey,
            serverRandom,
            password,
            oaepHashAlgo
        );

        console.log("✅ Encryption successful!");
        return encryptedPassword;
    } catch (error) {
        // Provide user-friendly error messages
        if (error instanceof Error && error.message.includes("too long")) {
            console.error("❌ Error: Password is too long for encryption");
            console.error(`   Try using a shorter password (max ${maxPasswordLength} characters)`);
            throw new Error(`Password is too long for encryption. Maximum: ${maxPasswordLength} characters`);
        }

        console.error("❌ Encryption failed:", error);
        throw error;
    }
}

/**
 * Main function
 */
async function main(): Promise<void> {
    // Get password from command line
    const password = process.argv[2];

    if (!password) {
        console.error("❌ Error: Password required");
        console.log("\nUsage: bun src/encryptClient.ts <password>");
        console.log("Example: bun src/encryptClient.ts mypassword123");
        process.exit(1);
    }

    console.log("📖 กำลังโหลด session data...");

    // Load session
    const session = await loadSession();
    console.log("✅ Session loaded");

    // Encrypt password
    const encryptedPassword = encryptPassword(
        password,
        session.e2eeSid,
        session.pubKey,
        session.serverRandom,
        session.oaepHashAlgo
    );

    console.log("\n📦 Encrypted Password:");
    console.log(encryptedPassword);

    console.log("\n💡 Tip: Copy the encrypted password and use it with verifyServer.ts");
    console.log(`   Example: bun src/verifyServer.ts "${encryptedPassword}"`);
}

// Run
main().catch((error) => {
    console.error("❌ Error:", error);
    process.exit(1);
});

