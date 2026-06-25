/*
 * Copyright 2016 SimplifyOps, Inc. (http://simplifyops.com)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.rundeck.plugins.jsch.net;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Generates TOTP (RFC 6238) one-time passwords from a base32-encoded shared secret.
 *
 * <p>Uses HMAC-SHA1 with a 30-second time step and 6-digit output — the same
 * parameters used by Google Authenticator, Authy, and most TOTP implementations.
 * No external libraries are required.
 */
public final class TotpGenerator {

    private static final int    TIME_STEP_SECONDS = 30;
    private static final int    DIGITS            = 6;
    private static final String HMAC_ALGORITHM    = "HmacSHA1";

    private static final String BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    private TotpGenerator() {}

    /**
     * Generate the current TOTP code for the given base32-encoded secret.
     *
     * @param base32Secret base32-encoded shared secret (case-insensitive, padding optional)
     * @return zero-padded 6-digit TOTP code
     * @throws IllegalArgumentException if the secret cannot be decoded
     * @throws RuntimeException         if the HMAC computation fails (should never happen)
     */
    public static String generate(String base32Secret) {
        long counter = System.currentTimeMillis() / 1000L / TIME_STEP_SECONDS;
        return generateForCounter(base32Secret, counter);
    }

    /**
     * Generate a TOTP code for a specific counter value (useful for testing).
     *
     * @param base32Secret base32-encoded shared secret
     * @param counter      TOTP counter (floor(unix_time / time_step))
     * @return zero-padded 6-digit TOTP code
     */
    static String generateForCounter(String base32Secret, long counter) {
        byte[] key = decodeBase32(base32Secret);

        // Encode counter as 8-byte big-endian
        byte[] msg = new byte[8];
        long c = counter;
        for (int i = 7; i >= 0; i--) {
            msg[i] = (byte) (c & 0xFFL);
            c >>= 8;
        }

        byte[] hash = hmacSha1(key, msg);

        // Dynamic truncation (RFC 4226 §5.4)
        int offset = hash[hash.length - 1] & 0x0F;
        int code = ((hash[offset]     & 0x7F) << 24)
                 | ((hash[offset + 1] & 0xFF) << 16)
                 | ((hash[offset + 2] & 0xFF) <<  8)
                 |  (hash[offset + 3] & 0xFF);

        int otp = code % 1_000_000; // 10^DIGITS
        return String.format("%0" + DIGITS + "d", otp);
    }

    /**
     * Decode a base32 string (RFC 4648) to bytes.
     * Accepts both upper- and lower-case input; ignores '=' padding and whitespace.
     */
    static byte[] decodeBase32(String encoded) {
        if (encoded == null || encoded.isEmpty()) {
            throw new IllegalArgumentException("TOTP secret must not be empty");
        }
        // Normalise: upper-case, strip padding / whitespace
        String s = encoded.toUpperCase().replaceAll("[^A-Z2-7]", "");
        if (s.isEmpty()) {
            throw new IllegalArgumentException("TOTP secret contains no valid base32 characters");
        }

        int outputLen = s.length() * 5 / 8;
        byte[] out = new byte[outputLen];
        int buffer   = 0;
        int bitsLeft = 0;
        int idx      = 0;

        for (int i = 0; i < s.length(); i++) {
            int val = BASE32_ALPHABET.indexOf(s.charAt(i));
            if (val < 0) {
                continue; // already stripped above, but be defensive
            }
            buffer    = (buffer << 5) | val;
            bitsLeft += 5;
            if (bitsLeft >= 8) {
                out[idx++] = (byte) ((buffer >> (bitsLeft - 8)) & 0xFF);
                bitsLeft  -= 8;
            }
        }
        return out;
    }

    private static byte[] hmacSha1(byte[] key, byte[] data) {
        try {
            SecretKeySpec spec = new SecretKeySpec(key, HMAC_ALGORITHM);
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(spec);
            return mac.doFinal(data);
        } catch (Exception e) {
            throw new RuntimeException("TOTP HMAC-SHA1 computation failed", e);
        }
    }
}
