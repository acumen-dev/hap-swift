// HAPSessionCipher.swift
// Copyright 2026 Monagle Pty Ltd

import Foundation
import Crypto
import HAPCrypto

// MARK: - HAPSessionCipher

/// The keys and nonce counters of one encrypted HAP session, as a value.
///
/// ``HAPSession`` wraps one of these in an actor. A transport that must
/// encrypt a frame and hand it to its socket in one unsuspended step (so
/// frames reach the wire in the order their counters were used) holds one
/// directly under its own lock.
public struct HAPSessionCipher: Sendable {
    private let readKey: SymmetricKey
    private let writeKey: SymmetricKey
    private var readCounter: UInt64 = 0
    private var writeCounter: UInt64 = 0

    /// - Parameters:
    ///   - readKey: The key incoming frames are decrypted with.
    ///   - writeKey: The key outgoing frames are encrypted with.
    public init(readKey: SymmetricKey, writeKey: SymmetricKey) {
        self.readKey = readKey
        self.writeKey = writeKey
    }

    // MARK: - Encrypt

    /// The most plaintext one frame carries (HAP spec §6.5.2).
    public static let maximumFrameLength = 1024

    /// Encrypts plaintext into HAP session frames, splitting it into frames of at
    /// most ``maximumFrameLength`` bytes; the frames are returned concatenated, in
    /// counter order, ready to send as one write.
    ///
    /// HAP spec §6.5.2 frame layout:
    /// ```
    /// [2-byte LE: plaintext length N] [N bytes: ChaCha20 ciphertext] [16 bytes: Poly1305 tag]
    /// ```
    /// The 2-byte length header is used as the AAD (additional authenticated data) for
    /// ChaCha20-Poly1305, so it is integrity-protected alongside the ciphertext.
    /// Empty plaintext is one empty frame.
    public mutating func encrypt(_ plaintext: Data) throws -> Data {
        var frames = Data()
        var offset = plaintext.startIndex
        repeat {
            let end = plaintext.index(offset, offsetBy: Self.maximumFrameLength, limitedBy: plaintext.endIndex)
                ?? plaintext.endIndex
            frames.append(try encryptFrame(Data(plaintext[offset ..< end])))
            offset = end
        } while offset < plaintext.endIndex
        return frames
    }

    private mutating func encryptFrame(_ chunk: Data) throws -> Data {
        // 2-byte LE PLAINTEXT length — this is both the frame header and the AAD.
        let length = chunk.count
        var aad = Data(count: 2)
        aad[0] = UInt8(length & 0xFF)
        aad[1] = UInt8((length >> 8) & 0xFF)

        let nonce = HAPEncryption.buildNonce(counter: writeCounter)
        let ciphertextAndTag = try HAPEncryption.encrypt(plaintext: chunk, key: writeKey, nonce: nonce, aad: aad)

        // Frame: [2-byte header (AAD)] + [ciphertext + 16-byte tag]
        var frame = aad
        frame.append(ciphertextAndTag)

        writeCounter += 1
        return frame
    }

    // MARK: - Decrypt

    /// Attempts to decrypt a complete HAP session frame from the front of `buffer`.
    ///
    /// Returns decrypted plaintext and removes the frame from `buffer` if a complete
    /// frame is available, `nil` if more data is needed. Throws
    /// `HAPCryptoError.decryptionFailed` if the frame is present but authentication fails.
    ///
    /// HAP spec §5.5.5: the 2-byte LE **plaintext** length is the frame header and is used as AAD.
    /// Total frame size = 2 (header) + N (ciphertext) + 16 (auth tag).
    public mutating func decryptFrame(from buffer: inout Data) throws -> Data? {
        guard buffer.count >= 2 else { return nil }

        // Header encodes PLAINTEXT length N; ciphertext occupies N bytes, auth tag 16 bytes.
        let plaintextLength = Int(buffer[buffer.startIndex]) | (Int(buffer[buffer.startIndex + 1]) << 8)
        let totalFrameSize = 2 + plaintextLength + 16

        guard buffer.count >= totalFrameSize else { return nil }  // incomplete frame — wait

        let aad = Data(buffer[buffer.startIndex ..< buffer.startIndex + 2])
        let ciphertextAndTag = Data(buffer[buffer.startIndex + 2 ..< buffer.startIndex + totalFrameSize])

        let nonce = HAPEncryption.buildNonce(counter: readCounter)
        let plaintext = try HAPEncryption.decrypt(ciphertext: ciphertextAndTag, key: readKey, nonce: nonce, aad: aad)

        readCounter += 1
        buffer.removeFirst(totalFrameSize)

        return plaintext
    }
}
