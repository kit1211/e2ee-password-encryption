/**
 * Type definitions for E2EE cryptographic operations
 */

/**
 * Supported hash algorithms for OAEP
 */
export type HashAlgorithm = 'SHA-1' | 'SHA-224' | 'SHA-256' | 'SHA-384' | 'SHA-512';

/**
 * RSA public key format (modulus,exponent)
 */
export interface RSAPublicKey {
    modulus: string;  // Hex string
    exponent: string; // Hex string
}

/**
 * Encryption result format
 * Format: "e2eeSid,label:encryptedHex" or "e2eeSid,label:encryptedHex,changePinData"
 */
export type EncryptionResult = string;

/**
 * Byte array type (used throughout crypto operations)
 */
export type ByteArray = number[];

/**
 * Hex string type
 */
export type HexString = string;

