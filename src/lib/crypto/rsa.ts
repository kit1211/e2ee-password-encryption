/**
 * RSA encryption and OAEP padding implementation
 * Converted from amRsa namespace in ame2eea.js
 */

import { BigInteger, nbi } from './biginteger';
import { sha1, sha224, sha256, sha384, sha512 } from './sha';
import type { ByteArray, HexString, HashAlgorithm } from './types';
import { generateRandom, xor, zeroPad, hexEncode, SecureRandom } from './utils';

/**
 * RSA Key class for public key operations
 */
export class RSAKey {
    n: BigInteger | null = null;  // modulus
    e: number = 0;                 // public exponent
    d: BigInteger | null = null;   // private exponent (not used for encryption)
    p: BigInteger | null = null;   // prime p (not used)
    q: BigInteger | null = null;   // prime q (not used)
    dmp1: BigInteger | null = null;
    dmq1: BigInteger | null = null;
    coeff: BigInteger | null = null;

    /**
     * Set public key from modulus and exponent (hex strings)
     */
    setPublic(N: string, E: string): void {
        if (N != null && E != null && N.length > 0 && E.length > 0) {
            this.n = new BigInteger(N, 16);
            this.e = parseInt(E, 16);
        } else {
            throw new Error('Invalid RSA public key');
        }
    }

    /**
     * Perform RSA public key operation
     */
    doPublic(x: BigInteger): BigInteger {
        return x.modPowInt(this.e, this.n!);
    }

    /**
     * Encrypt data using RSA (returns hex string)
     */
    encrypt(m: BigInteger): string | null {
        if (m == null) {
            return null;
        }

        const c = this.doPublic(m);
        if (c == null) {
            return null;
        }

        const h = c.toString(16);

        if ((h.length & 1) === 0) {
            return h;
        } else {
            return '0' + h;
        }
    }
}

/**
 * Get hash function based on algorithm name
 */
function getHashFunction(hashAlgo: HashAlgorithm): (data: ByteArray) => ByteArray {
    switch (hashAlgo) {
        case 'SHA-1':
            return sha1;
        case 'SHA-224':
            return sha224;
        case 'SHA-256':
            return sha256;
        case 'SHA-384':
            return sha384;
        case 'SHA-512':
            return sha512;
        default:
            throw new Error(`HASH algorithm is not recognized, hashAlgo=${hashAlgo}`);
    }
}

/**
 * Get hash output length in bytes
 */
function getHashLength(hashAlgo: HashAlgorithm): number {
    switch (hashAlgo) {
        case 'SHA-1':
            return 20;
        case 'SHA-224':
            return 28;
        case 'SHA-256':
            return 32;
        case 'SHA-384':
            return 48;
        case 'SHA-512':
            return 64;
        default:
            throw new Error(`HASH algorithm is not recognized, hashAlgo=${hashAlgo}`);
    }
}

/**
 * MGF1 mask generation function
 */
function MGF1(Z: ByteArray, l: number, hashAlgo: HashAlgorithm): ByteArray {
    const cnt: ByteArray = [];
    const output: ByteArray = [];
    let hashes: ByteArray = [];
    let outputLen = 0;
    const hashFunc = getHashFunction(hashAlgo);

    for (let i = 0; outputLen < l; i++) {
        cnt[0] = (i >> 24) & 255;
        cnt[1] = (i >> 16) & 255;
        cnt[2] = (i >> 8) & 255;
        cnt[3] = i & 255;

        const input = Z.concat(cnt);
        hashes = hashFunc(input);

        for (let j = 0; j < hashes.length && outputLen < l; j++, outputLen++) {
            output[outputLen] = hashes[j]!;
        }
    }

    return output;
}

/**
 * OAEP encoding
 * @param keyLength Key length in bytes (modulus length / 2)
 * @param label Label byte array
 * @param message Message to encode
 * @param hashAlgo Hash algorithm to use
 * @returns Encoded message as byte array
 */
export function oaepEncode(
    keyLength: number,
    label: ByteArray,
    message: ByteArray,
    hashAlgo: HashAlgorithm
): ByteArray {
    const hashFunc = getHashFunction(hashAlgo);
    const hLen = getHashLength(hashAlgo);

    const mLen = message.length;
    if (mLen > keyLength - 2 * hLen - 2) {
        throw new Error('The message to be encrypted is too long');
    }

    // Create padding string PS
    const padding: ByteArray = [];
    const psLen = keyLength - mLen - 2 * hLen - 2;
    for (let i = 0; i < psLen; i++) {
        padding[i] = 0;
    }

    // Create data block DB = lHash || PS || 0x01 || M
    const lHash = hashFunc(label);
    let DB: ByteArray = [];
    DB = DB.concat(lHash, padding, [1], message);

    // Generate random seed
    const seed = generateRandom(hLen);

    // Create masked DB: dbMask = MGF(seed, k - hLen - 1)
    const dbMask = MGF1(seed, keyLength - hLen - 1, hashAlgo);
    const maskedDB = xor(DB, dbMask);

    // Create masked seed: seedMask = MGF(maskedDB, hLen)
    const seedMask = MGF1(maskedDB, hLen, hashAlgo);
    const maskedSeed = xor(seed, seedMask);

    // EM = 0x00 || maskedSeed || maskedDB
    const EM = [0].concat(maskedSeed, maskedDB);

    return EM;
}

/**
 * OAEP encryption namespace
 */
export const oaep = {
    /**
     * Encrypt with RSA-OAEP and generate random label
     */
    encryptAndGenLabel(
        modulus: string,
        exponent: string,
        message: ByteArray,
        hashAlgo: HashAlgorithm
    ): string {
        const labelSize = 16;
        const label = new Array(labelSize);
        const rnd = new SecureRandom();
        rnd.nextBytes(label);

        const sLabel = hexEncode(label);
        const paddedLabel = zeroPad(sLabel, labelSize * 2);

        const encrypted = this.encrypt(modulus, exponent, label, message, hashAlgo);

        return paddedLabel + ':' + encrypted;
    },

    /**
     * Encrypt with RSA-OAEP
     */
    encrypt(
        modulus: string,
        exponent: string,
        label: ByteArray,
        message: ByteArray,
        hashAlgo: HashAlgorithm
    ): string {
        const rsa = new RSAKey();
        rsa.setPublic(modulus, exponent);

        const encoded = oaepEncode(modulus.length / 2, label, message, hashAlgo);

        // Create BigInteger from byte array (base 256)
        const m = new BigInteger(null);
        m.fromString(encoded, 256);

        const encrypted = rsa.encrypt(m);

        if (!encrypted) {
            throw new Error('RSA encryption failed');
        }

        const padded = zeroPad(encrypted, modulus.length);
        return padded.toUpperCase();
    }
};

/**
 * PKCS#1 v1.5 padding (not used in E2EE but included for completeness)
 */
export function pkcs1pad2(data: ByteArray, keyLength: number): ByteArray {
    if (keyLength < data.length + 11) {
        throw new Error('Message too long for RSA');
    }

    const header: ByteArray = [0, 2];
    const psLen = keyLength - data.length - 2;
    const ps = new Array(psLen);

    const rng = new SecureRandom();
    const x = new Array(1);

    for (let i = 0; i < psLen - 1; i++) {
        x[0] = 0;
        while (x[0] === 0) {
            rng.nextBytes(x);
        }
        ps[i] = x[0];
    }
    ps[psLen - 1] = 0;

    return header.concat(ps, data);
}

/**
 * PKCS#1 encryption namespace (not used in E2EE)
 */
export const pkcs1 = {
    encrypt(modulus: string, exponent: string, data: ByteArray): string {
        const rsa = new RSAKey();
        rsa.setPublic(modulus, exponent);

        const padded = pkcs1pad2(data, modulus.length / 2);
        const encrypted = rsa.encrypt(new BigInteger(padded));

        if (!encrypted) {
            throw new Error('RSA encryption failed');
        }

        const result = zeroPad(encrypted, modulus.length);
        return result.toUpperCase();
    }
};

