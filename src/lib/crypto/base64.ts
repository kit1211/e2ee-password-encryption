/**
 * Base64 encoder
 * Converted from Base64 namespace in ame2eea.js
 * 
 * Based on Closure Library's base64 implementation
 * Copyright 2007 The Closure Library Authors
 * Licensed under the Apache License, Version 2.0
 */

import type { ByteArray } from './types';

// Base64 alphabet
const ENCODED_VALS_BASE = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' + 'abcdefghijklmnopqrstuvwxyz' + '0123456789';
const ENCODED_VALS = ENCODED_VALS_BASE + '+/=';
const ENCODED_VALS_WEBSAFE = ENCODED_VALS_BASE + '-_.';

// Character maps (initialized lazily)
let byteToCharMap: { [key: number]: string } | null = null;
let charToByteMap: { [key: string]: number } | null = null;
let byteToCharMapWebSafe: { [key: number]: string } | null = null;
let charToByteMapWebSafe: { [key: string]: number } | null = null;

/**
 * Initialize encoding/decoding maps
 */
function init(): void {
    if (!byteToCharMap) {
        byteToCharMap = {};
        charToByteMap = {};
        byteToCharMapWebSafe = {};
        charToByteMapWebSafe = {};

        for (let i = 0; i < ENCODED_VALS.length; i++) {
            byteToCharMap[i] = ENCODED_VALS.charAt(i);
            charToByteMap[byteToCharMap[i]!] = i;
            byteToCharMapWebSafe[i] = ENCODED_VALS_WEBSAFE.charAt(i);
            charToByteMapWebSafe[byteToCharMapWebSafe[i]!] = i;
        }
    }
}

/**
 * Encode byte array to Base64 string
 * @param data Byte array to encode
 * @param webSafe If true, use web-safe encoding (- and _ instead of + and /)
 * @returns Base64 encoded string
 */
export function encodeByteArray(data: ByteArray, webSafe: boolean = false): string {
    init();

    const charMap = webSafe ? byteToCharMapWebSafe! : byteToCharMap!;
    const result: string[] = [];

    for (let i = 0; i < data.length; i += 3) {
        const byte1 = data[i]!;
        const hasByte2 = i + 1 < data.length;
        const byte2 = hasByte2 ? data[i + 1]! : 0;
        const hasByte3 = i + 2 < data.length;
        const byte3 = hasByte3 ? data[i + 2]! : 0;

        const outByte1 = byte1 >> 2;
        const outByte2 = ((byte1 & 3) << 4) | (byte2 >> 4);
        let outByte3 = ((byte2 & 15) << 2) | (byte3 >> 6);
        let outByte4 = byte3 & 63;

        if (!hasByte3) {
            outByte4 = 64;
            if (!hasByte2) {
                outByte3 = 64;
            }
        }

        result.push(charMap[outByte1]!, charMap[outByte2]!, charMap[outByte3]!, charMap[outByte4]!);
    }

    return result.join('');
}

