// HAPSession.swift
// Copyright 2026 Monagle Pty Ltd

import Foundation
import Crypto
import HAPCrypto

// MARK: - HAPSession

/// An encrypted HAP session as an actor. See ``HAPSessionCipher`` for the frame format.
public actor HAPSession {
    private var cipher: HAPSessionCipher?

    public var isEncrypted: Bool { cipher != nil }

    public init() {}

    public func establishSession(readKey: SymmetricKey, writeKey: SymmetricKey) {
        cipher = HAPSessionCipher(readKey: readKey, writeKey: writeKey)
    }

    // MARK: - Encrypt

    /// Encrypts plaintext into a HAP session frame (HAP spec §5.5.5).
    public func encrypt(_ plaintext: Data) throws -> Data {
        guard cipher != nil else { throw HAPCryptoError.encryptionFailed }
        return try cipher!.encrypt(plaintext)
    }

    // MARK: - Decrypt

    /// Attempts to decrypt a complete HAP session frame from the buffer.
    ///
    /// Returns decrypted plaintext if a complete frame is available, `nil` if more data is needed.
    /// Throws `HAPCryptoError.decryptionFailed` if the frame is present but authentication fails.
    public func decryptFrame(from buffer: inout Data) throws -> Data? {
        guard cipher != nil else { throw HAPCryptoError.decryptionFailed }
        return try cipher!.decryptFrame(from: &buffer)
    }
}
