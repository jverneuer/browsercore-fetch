/**
 * Test-local node:crypto-backed {@link CryptoProvider} for the REAL https
 * dial path (tests may import node built-ins; the package itself never does
 * — the hermeticity rule).
 *
 * A real TLS handshake needs the FULL provider surface — AEAD record
 * protection, HKDF/HMAC/hash key schedule, X25519/ML-KEM/ECDH key exchange,
 * certificate signature verification — so the deterministic test provider
 * (which only carries randomBytes) is not enough here. This mirrors the
 * node:crypto-backed provider the tls package's own live tests and
 * browsersmith's platform use; `@browsercore/crypto` ships the Noble
 * backends, this helper wires node:crypto around them.
 */

import {
    randomBytes as nodeRandomBytes,
    createHash,
    createHmac,
    hkdfSync,
    createCipheriv,
    createDecipheriv,
    createECDH,
    createPublicKey,
    createVerify,
    verify as nodeVerify,
    constants,
} from "node:crypto";
import type {
    CipherCCM,
    CipherChaCha20Poly1305,
    CipherGCM,
    DecipherCCM,
    DecipherChaCha20Poly1305,
    DecipherGCM,
} from "node:crypto";
import {
    NobleX25519Backend,
    NobleMlKem768Backend,
    assertNever,
    DecryptError,
    UnsupportedAlgorithmError,
} from "@browsercore/crypto";
import type { MLKEM768KeyPair, X25519Backend } from "@browsercore/crypto";
import type {
    CryptoProvider,
    EcdhCurve,
    EcdhKeyPair,
    HashId,
    X25519KeyPair,
} from "@browsercore/contracts";

/** AEAD authentication tag length for every cipher TLS uses (bytes). */
const AEAD_TAG_LENGTH = 16;

/** The four AEAD ciphers this provider supports. */
type TestAeadCipher = "AES-128-GCM" | "AES-256-GCM" | "AES-128-CCM" | "ChaCha20-Poly1305";

/** Map a branded {@link HashId} to the algorithm string `node:crypto` expects. */
function hashAlgorithmName(hash: HashId): string {
    switch (hash) {
        case "SHA-256":
            return "sha256";
        case "SHA-384":
            return "sha384";
        default:
            return assertNever(hash);
    }
}

/** node:crypto cipher classes with the AEAD tag surface (setAAD/getAuthTag). */
type AeadCipher = CipherGCM | CipherCCM | CipherChaCha20Poly1305;
/** node:crypto decipher classes with the AEAD tag surface (setAAD/setAuthTag). */
type AeadDecipher = DecipherGCM | DecipherCCM | DecipherChaCha20Poly1305;

/** Construct the node:crypto AEAD cipher for a branded cipher id (literal algorithm strings so the typed overloads resolve). */
function makeAeadCipher(cipher: TestAeadCipher, key: Uint8Array, nonce: Uint8Array): AeadCipher {
    switch (cipher) {
        case "AES-128-GCM":
            return createCipheriv("aes-128-gcm", key, nonce);
        case "AES-256-GCM":
            return createCipheriv("aes-256-gcm", key, nonce);
        case "AES-128-CCM":
            return createCipheriv("aes-128-ccm", key, nonce, { authTagLength: AEAD_TAG_LENGTH });
        case "ChaCha20-Poly1305":
            return createCipheriv("chacha20-poly1305", key, nonce);
        default:
            return assertNever(cipher);
    }
}

/** Decipher counterpart of {@link makeAeadCipher}. */
function makeAeadDecipher(cipher: TestAeadCipher, key: Uint8Array, nonce: Uint8Array): AeadDecipher {
    switch (cipher) {
        case "AES-128-GCM":
            return createDecipheriv("aes-128-gcm", key, nonce);
        case "AES-256-GCM":
            return createDecipheriv("aes-256-gcm", key, nonce);
        case "AES-128-CCM":
            return createDecipheriv("aes-128-ccm", key, nonce, { authTagLength: AEAD_TAG_LENGTH });
        case "ChaCha20-Poly1305":
            return createDecipheriv("chacha20-poly1305", key, nonce);
        default:
            return assertNever(cipher);
    }
}

/** AEAD-encrypt; ciphertext with the 16-byte authentication tag appended. */
function aeadEncrypt(cipher: TestAeadCipher, key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Uint8Array {
    const enc = makeAeadCipher(cipher, key, nonce);
    enc.setAAD(aad, { plaintextLength: plaintext.length });
    const out = new Uint8Array(enc.update(plaintext));
    const final = new Uint8Array(enc.final());
    const tag = new Uint8Array(enc.getAuthTag());
    const result = new Uint8Array(out.length + final.length + tag.length);
    result.set(out, 0);
    result.set(final, out.length);
    result.set(tag, out.length + final.length);
    return result;
}

/** AEAD-decrypt; ciphertext with the 16-byte tag appended. */
function aeadDecrypt(cipher: TestAeadCipher, key: Uint8Array, nonce: Uint8Array, ciphertextAndTag: Uint8Array, aad: Uint8Array): Uint8Array {
    if (ciphertextAndTag.length < AEAD_TAG_LENGTH) {
        throw new DecryptError(cipher);
    }
    const tagStart = ciphertextAndTag.length - AEAD_TAG_LENGTH;
    const ciphertext = ciphertextAndTag.subarray(0, tagStart);
    const tag = ciphertextAndTag.subarray(tagStart);
    const dec = makeAeadDecipher(cipher, key, nonce);
    dec.setAuthTag(tag);
    dec.setAAD(aad, { plaintextLength: ciphertext.length });
    try {
        const plaintext = new Uint8Array(dec.update(ciphertext));
        const final = new Uint8Array(dec.final());
        const out = new Uint8Array(plaintext.length + final.length);
        out.set(plaintext, 0);
        out.set(final, plaintext.length);
        return out;
    } catch (cause) {
        throw new DecryptError(cipher, { cause: cause as Error });
    }
}

/** Map a branded {@link EcdhCurve} to the `node:crypto` curve name. */
function ecdhCurveToNode(curve: EcdhCurve): string {
    switch (curve) {
        case "secp256r1":
            return "prime256v1";
        case "secp384r1":
            return "secp384r1";
        default:
            return assertNever(curve);
    }
}

/**
 * Build a COMPLETE `CryptoProvider` backed by `node:crypto` (Noble X25519 and
 * ML-KEM-768 backends — the same reference implementations production uses).
 */
export function createNodeCryptoProvider(
    x25519Backend: X25519Backend = new NobleX25519Backend(),
    mlkem768Backend: NobleMlKem768Backend = new NobleMlKem768Backend(),
): CryptoProvider {
    return {
        randomBytes(length: number): Uint8Array {
            return nodeRandomBytes(length);
        },
        sha256(data: Uint8Array): Uint8Array {
            return new Uint8Array(createHash("sha256").update(data).digest());
        },
        sha384(data: Uint8Array): Uint8Array {
            return new Uint8Array(createHash("sha384").update(data).digest());
        },
        hkdf(hash: HashId, salt: Uint8Array, ikm: Uint8Array, info: Uint8Array, length: number): Uint8Array {
            const key = hkdfSync(hashAlgorithmName(hash), ikm, salt, info, length);
            return new Uint8Array(key);
        },
        hmac(hash: HashId, key: Uint8Array, data: Uint8Array): Uint8Array {
            return new Uint8Array(createHmac(hashAlgorithmName(hash), key).update(data).digest());
        },
        aes128GcmEncrypt(key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Uint8Array {
            return aeadEncrypt("AES-128-GCM", key, nonce, plaintext, aad);
        },
        aes128GcmDecrypt(key: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array, aad: Uint8Array): Uint8Array {
            return aeadDecrypt("AES-128-GCM", key, nonce, ciphertext, aad);
        },
        aes256GcmEncrypt(key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Uint8Array {
            return aeadEncrypt("AES-256-GCM", key, nonce, plaintext, aad);
        },
        aes256GcmDecrypt(key: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array, aad: Uint8Array): Uint8Array {
            return aeadDecrypt("AES-256-GCM", key, nonce, ciphertext, aad);
        },
        aes128CcmEncrypt(key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Uint8Array {
            return aeadEncrypt("AES-128-CCM", key, nonce, plaintext, aad);
        },
        aes128CcmDecrypt(key: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array, aad: Uint8Array): Uint8Array {
            return aeadDecrypt("AES-128-CCM", key, nonce, ciphertext, aad);
        },
        chacha20Poly1305Encrypt(key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Uint8Array {
            return aeadEncrypt("ChaCha20-Poly1305", key, nonce, plaintext, aad);
        },
        chacha20Poly1305Decrypt(key: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array, aad: Uint8Array): Uint8Array {
            return aeadDecrypt("ChaCha20-Poly1305", key, nonce, ciphertext, aad);
        },
        x25519GenerateKeyPair(): X25519KeyPair {
            const secretKey = nodeRandomBytes(32);
            const publicKey = x25519Backend.publicKey(secretKey);
            return { publicKey, secretKey };
        },
        x25519SharedSecret(secretKey: Uint8Array, peerPublicKey: Uint8Array): Uint8Array {
            return x25519Backend.sharedSecret(secretKey, peerPublicKey);
        },
        mlkem768GenerateKeyPair(): MLKEM768KeyPair {
            return mlkem768Backend.generateKeyPair();
        },
        mlkem768Decapsulate(secretKey: Uint8Array, ciphertext: Uint8Array): Uint8Array {
            return mlkem768Backend.decapsulate(secretKey, ciphertext);
        },
        x25519MLKEM768SharedSecret(
            x25519SecretKey: Uint8Array,
            x25519PeerPublicKey: Uint8Array,
            mlkemSecretKey: Uint8Array,
            mlkemCiphertext: Uint8Array,
        ): Uint8Array {
            // draft-ietf-tls-ecdhe-mlkem: ML-KEM shared secret || X25519
            // shared secret (post-quantum first).
            const postQuantum = mlkem768Backend.decapsulate(mlkemSecretKey, mlkemCiphertext);
            const classical = x25519Backend.sharedSecret(x25519SecretKey, x25519PeerPublicKey);
            const hybrid = new Uint8Array(classical.length + postQuantum.length);
            hybrid.set(postQuantum, 0);
            hybrid.set(classical, postQuantum.length);
            return hybrid;
        },
        ecdhGenerateKeyPair(curve: EcdhCurve): EcdhKeyPair {
            const ecdh = createECDH(ecdhCurveToNode(curve));
            ecdh.generateKeys();
            // getPrivateKey() strips leading zeros — left-pad to fixed width.
            const scalarLength = curve === "secp256r1" ? 32 : 48;
            const rawScalar = ecdh.getPrivateKey();
            const secretKey = new Uint8Array(scalarLength);
            secretKey.set(rawScalar, scalarLength - rawScalar.length);
            return {
                curve,
                publicKey: new Uint8Array(ecdh.getPublicKey()),
                secretKey,
            };
        },
        ecdhSharedSecret(curve: EcdhCurve, secretKey: Uint8Array, peerPublicKey: Uint8Array): Uint8Array {
            const ecdh = createECDH(ecdhCurveToNode(curve));
            ecdh.setPrivateKey(secretKey);
            return new Uint8Array(ecdh.computeSecret(peerPublicKey));
        },
        verifySignature(scheme: string, publicKey: Uint8Array, signature: Uint8Array, data: Uint8Array): boolean {
            const key = createPublicKey({ key: Buffer.from(publicKey), format: "der", type: "spki" });
            switch (scheme) {
                case "ecdsa_secp256r1_sha256":
                    return createVerify("sha256").update(data).verify(key, signature);
                case "ecdsa_secp384r1_sha384":
                    return createVerify("sha384").update(data).verify(key, signature);
                case "ecdsa_secp521r1_sha512":
                    return createVerify("sha512").update(data).verify(key, signature);
                case "ed25519":
                    // PureEdDSA: node:crypto takes a null digest — the
                    // signature algorithm hashes internally (RFC 8410).
                    return nodeVerify(null, data, key, signature);
                case "rsa_pss_rsae_sha256":
                    return createVerify("sha256").update(data).verify(
                        { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 },
                        signature,
                    );
                case "rsa_pss_rsae_sha384":
                    return createVerify("sha384").update(data).verify(
                        { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 48 },
                        signature,
                    );
                case "rsa_pss_rsae_sha512":
                    return createVerify("sha512").update(data).verify(
                        { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 64 },
                        signature,
                    );
                case "rsa_pkcs1_sha256":
                    return createVerify("sha256").update(data).verify(
                        { key, padding: constants.RSA_PKCS1_PADDING },
                        signature,
                    );
                case "rsa_pkcs1_sha384":
                    return createVerify("sha384").update(data).verify(
                        { key, padding: constants.RSA_PKCS1_PADDING },
                        signature,
                    );
                case "rsa_pkcs1_sha512":
                    return createVerify("sha512").update(data).verify(
                        { key, padding: constants.RSA_PKCS1_PADDING },
                        signature,
                    );
                case "rsa_pkcs1_sha1":
                    // Certificate-signature verification only (the sha1
                    // leniency flag's scheme — no TLS 1.3 CertificateVerify
                    // ever uses sha1).
                    return createVerify("sha1").update(data).verify(
                        { key, padding: constants.RSA_PKCS1_PADDING },
                        signature,
                    );
                case "ecdsa_sha1":
                    return createVerify("sha1").update(data).verify(key, signature);
                default:
                    throw new UnsupportedAlgorithmError(`unsupported signature scheme: ${scheme}`);
            }
        },
        aesEcbEncrypt(key: Uint8Array, block: Uint8Array): Uint8Array {
            const algorithm = key.length === 16 ? "aes-128-ecb" : "aes-256-ecb";
            const cipher = createCipheriv(algorithm, key, new Uint8Array(0));
            cipher.setAutoPadding(false);
            const out = new Uint8Array(cipher.update(block));
            const final = new Uint8Array(cipher.final());
            const result = new Uint8Array(out.length + final.length);
            result.set(out, 0);
            result.set(final, out.length);
            return result;
        },
    };
}
