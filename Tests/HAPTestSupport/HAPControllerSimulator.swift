// HAPControllerSimulator.swift
// Copyright 2026 Monagle Pty Ltd

import Foundation
import Crypto
import HAPCore
import HAPCrypto

// MARK: - HAPControllerSimulator
//
// Simulates the iOS/macOS HomeKit controller side of the HAP pairing protocol.
// Used only by tests — drives the state machines directly, or a server over TCP.

package struct HAPControllerSimulator: Sendable {
    package let pairingID: String
    package let identity: HAPIdentity

    package init(pairingID: String = "TestController") {
        self.pairingID = pairingID
        self.identity = HAPIdentity()
    }

    // MARK: - Pair Setup

    /// Build pair-setup M1 (SRP start).
    package func buildM1() -> Data {
        TLV8.encode([
            (type: TLV8Type.state.rawValue,  value: Data([0x01])),
            (type: TLV8Type.method.rawValue, value: Data([0x00])),
        ])
    }

    /// Parse M2 and build M3 (SRP client proof).
    package func buildM3(fromM2 m2Data: Data, setupCode: String) throws -> (m3: Data, srpClient: SRPClient, sessionKey: Data, serverProof: Data) {
        let m2 = try TLV8.decode(m2Data)
        guard let serverPublicKey = m2.first(where: { $0.type == TLV8Type.publicKey.rawValue })?.value,
              let salt = m2.first(where: { $0.type == TLV8Type.salt.rawValue })?.value else {
            throw HAPTestError.missingTLVField
        }

        let srpClient = SRPClient()
        let (clientProof, serverProof, sessionKey) = try srpClient.processServerChallenge(
            serverPublicKey: serverPublicKey,
            salt: salt,
            setupCode: setupCode
        )

        let m3 = TLV8.encode([
            (type: TLV8Type.state.rawValue,     value: Data([0x03])),
            (type: TLV8Type.publicKey.rawValue,  value: srpClient.clientPublicKey),
            (type: TLV8Type.proof.rawValue,      value: clientProof),
        ])

        return (m3: m3, srpClient: srpClient, sessionKey: sessionKey, serverProof: serverProof)
    }

    /// Verify M4 (server SRP proof).
    package func verifyM4(fromM4 m4Data: Data, expectedServerProof: Data) throws {
        let m4 = try TLV8.decode(m4Data)
        guard let state = m4.first(where: { $0.type == TLV8Type.state.rawValue })?.value.first,
              state == 0x04 else {
            throw HAPTestError.unexpectedState
        }
        if m4.contains(where: { $0.type == TLV8Type.error.rawValue }) { throw HAPTestError.pairingError }
        // The accessory proves it knows the setup code too.
        guard m4.first(where: { $0.type == TLV8Type.proof.rawValue })?.value == expectedServerProof else {
            throw HAPTestError.signatureVerificationFailed
        }
    }

    /// The TLV error code in a pairing response, if it carries one.
    package static func errorCode(in response: Data) throws -> UInt8? {
        try TLV8.decode(response).first(where: { $0.type == TLV8Type.error.rawValue })?.value.first
    }

    /// Build M5 (encrypted controller info) using the SRP session key.
    package func buildM5(sessionKey: Data) throws -> Data {
        // Derive iOSDeviceX
        let iosDeviceX = HAPKeyDerivation.deriveKey(
            inputKeyMaterial: sessionKey,
            salt: Data("Pair-Setup-Controller-Sign-Salt".utf8),
            info: Data("Pair-Setup-Controller-Sign-Info".utf8),
            outputByteCount: 32
        )

        let controllerID = Data(pairingID.utf8)

        // Build iOSDeviceInfo = iOSDeviceX || controllerPairingID || controllerLTPK
        var iosDeviceInfo = Data()
        iosDeviceX.withUnsafeBytes { iosDeviceInfo.append(contentsOf: $0) }
        iosDeviceInfo.append(controllerID)
        iosDeviceInfo.append(identity.publicKeyData)

        // Sign
        let signature = try identity.sign(iosDeviceInfo)

        // Build sub-TLV
        let subTLV = TLV8.encode([
            (type: TLV8Type.identifier.rawValue, value: controllerID),
            (type: TLV8Type.publicKey.rawValue,  value: identity.publicKeyData),
            (type: TLV8Type.signature.rawValue,  value: signature),
        ])

        // Encrypt with PS-Msg05
        let encKey = HAPKeyDerivation.derivePairSetupEncryptionKey(from: sessionKey)
        let nonce = HAPEncryption.buildNonce(from: "PS-Msg05")
        let encrypted = try HAPEncryption.encrypt(plaintext: subTLV, key: encKey, nonce: nonce)

        return TLV8.encode([
            (type: TLV8Type.state.rawValue,         value: Data([0x05])),
            (type: TLV8Type.encryptedData.rawValue,  value: encrypted),
        ])
    }

    /// Verify M6 and extract accessory LTPK.
    /// Returns the accessory long-term public key.
    package func verifyM6(fromM6 m6Data: Data, sessionKey: Data) throws -> Data {
        let m6 = try TLV8.decode(m6Data)
        guard let state = m6.first(where: { $0.type == TLV8Type.state.rawValue })?.value.first,
              state == 0x06 else {
            throw HAPTestError.unexpectedState
        }
        guard let encryptedData = m6.first(where: { $0.type == TLV8Type.encryptedData.rawValue })?.value else {
            throw HAPTestError.missingTLVField
        }

        let encKey = HAPKeyDerivation.derivePairSetupEncryptionKey(from: sessionKey)
        let nonce = HAPEncryption.buildNonce(from: "PS-Msg06")
        let decrypted = try HAPEncryption.decrypt(ciphertext: encryptedData, key: encKey, nonce: nonce)

        let subItems = try TLV8.decode(decrypted)
        guard let accessoryLTPK = subItems.first(where: { $0.type == TLV8Type.publicKey.rawValue })?.value,
              let accessorySignature = subItems.first(where: { $0.type == TLV8Type.signature.rawValue })?.value,
              let accessoryID = subItems.first(where: { $0.type == TLV8Type.identifier.rawValue })?.value else {
            throw HAPTestError.missingTLVField
        }

        // Verify accessory signature
        // Derive accessoryX
        let accessoryX = HAPKeyDerivation.deriveKey(
            inputKeyMaterial: sessionKey,
            salt: Data("Pair-Setup-Accessory-Sign-Salt".utf8),
            info: Data("Pair-Setup-Accessory-Sign-Info".utf8),
            outputByteCount: 32
        )

        var accessoryInfo = Data()
        accessoryX.withUnsafeBytes { accessoryInfo.append(contentsOf: $0) }
        accessoryInfo.append(accessoryID)
        accessoryInfo.append(accessoryLTPK)

        let valid = try HAPIdentity.verify(
            signature: accessorySignature,
            data: accessoryInfo,
            publicKey: accessoryLTPK
        )
        guard valid else { throw HAPTestError.signatureVerificationFailed }

        return accessoryLTPK
    }

    // MARK: - Pair Verify

    /// Build pair-verify M1 — returns M1 data and the controller's ephemeral private key.
    package func buildVerifyM1() -> (m1: Data, ephemeralPrivateKey: Curve25519.KeyAgreement.PrivateKey) {
        let ephemeralPrivateKey = Curve25519.KeyAgreement.PrivateKey()
        let ephemeralPublicKey = Data(ephemeralPrivateKey.publicKey.rawRepresentation)

        let m1 = TLV8.encode([
            (type: TLV8Type.state.rawValue,     value: Data([0x01])),
            (type: TLV8Type.publicKey.rawValue,  value: ephemeralPublicKey),
        ])

        return (m1: m1, ephemeralPrivateKey: ephemeralPrivateKey)
    }

    /// Parse M2, verify accessory signature, build M3.
    /// Returns M3 data and the ECDH shared secret.
    package func buildVerifyM3(
        fromM2 m2Data: Data,
        ephemeralPrivateKey: Curve25519.KeyAgreement.PrivateKey,
        accessoryLTPK: Data
    ) throws -> (m3: Data, sharedSecret: Data) {
        let m2 = try TLV8.decode(m2Data)
        guard let state = m2.first(where: { $0.type == TLV8Type.state.rawValue })?.value.first,
              state == 0x02 else {
            throw HAPTestError.unexpectedState
        }
        guard let accessoryEphemeralPubKeyData = m2.first(where: { $0.type == TLV8Type.publicKey.rawValue })?.value,
              let encryptedData = m2.first(where: { $0.type == TLV8Type.encryptedData.rawValue })?.value else {
            throw HAPTestError.missingTLVField
        }

        // ECDH
        let accessoryEphemeralPublicKey = try Curve25519.KeyAgreement.PublicKey(
            rawRepresentation: accessoryEphemeralPubKeyData
        )
        let sharedSecretObj = try ephemeralPrivateKey.sharedSecretFromKeyAgreement(with: accessoryEphemeralPublicKey)
        let sharedSecret = sharedSecretObj.withUnsafeBytes { Data($0) }

        // Derive encrypt key for pair-verify
        let encKey = HAPKeyDerivation.derivePairVerifyEncryptionKey(from: sharedSecret)
        let nonce = HAPEncryption.buildNonce(from: "PV-Msg02")
        let decrypted = try HAPEncryption.decrypt(ciphertext: encryptedData, key: encKey, nonce: nonce)

        let subItems = try TLV8.decode(decrypted)
        guard let accessorySignature = subItems.first(where: { $0.type == TLV8Type.signature.rawValue })?.value,
              let accessoryIdentifier = subItems.first(where: { $0.type == TLV8Type.identifier.rawValue })?.value else {
            throw HAPTestError.missingTLVField
        }

        // Verify accessory signature: AccessoryEphemeralPubKey || AccessoryPairingID || ControllerEphemeralPubKey
        let controllerEphemeralPubKey = Data(ephemeralPrivateKey.publicKey.rawRepresentation)
        var accessoryInfo = Data()
        accessoryInfo.append(accessoryEphemeralPubKeyData)
        accessoryInfo.append(accessoryIdentifier)
        accessoryInfo.append(controllerEphemeralPubKey)

        let validSig = try HAPIdentity.verify(
            signature: accessorySignature,
            data: accessoryInfo,
            publicKey: accessoryLTPK
        )
        guard validSig else { throw HAPTestError.signatureVerificationFailed }

        // Build M3: controller info + signature, encrypted
        let controllerID = Data(pairingID.utf8)
        var controllerInfo = Data()
        controllerInfo.append(controllerEphemeralPubKey)
        controllerInfo.append(controllerID)
        controllerInfo.append(accessoryEphemeralPubKeyData)

        let controllerSignature = try identity.sign(controllerInfo)

        let subTLV = TLV8.encode([
            (type: TLV8Type.identifier.rawValue, value: controllerID),
            (type: TLV8Type.signature.rawValue,  value: controllerSignature),
        ])

        let m3Nonce = HAPEncryption.buildNonce(from: "PV-Msg03")
        let m3Encrypted = try HAPEncryption.encrypt(plaintext: subTLV, key: encKey, nonce: m3Nonce)

        let m3 = TLV8.encode([
            (type: TLV8Type.state.rawValue,         value: Data([0x03])),
            (type: TLV8Type.encryptedData.rawValue,  value: m3Encrypted),
        ])

        return (m3: m3, sharedSecret: sharedSecret)
    }

    /// Verify pair-verify M4 (success confirmation).
    package func verifyM4(_ m4Data: Data) throws {
        let m4 = try TLV8.decode(m4Data)
        guard let state = m4.first(where: { $0.type == TLV8Type.state.rawValue })?.value.first,
              state == 0x04 else {
            throw HAPTestError.unexpectedState
        }
        let hasError = m4.contains(where: { $0.type == TLV8Type.error.rawValue })
        if hasError { throw HAPTestError.pairingError }
    }
}

// MARK: - Session helper for the controller side

package struct ControllerSession: Sendable {
    // Controller's perspective: encrypt with writeKey (Control-Write), decrypt with readKey (Control-Read)
    package var writeCounter: UInt64 = 0
    package var readCounter: UInt64 = 0
    package let writeKey: SymmetricKey  // Control-Write-Encryption-Key: controller encrypts, accessory decrypts
    package let readKey: SymmetricKey   // Control-Read-Encryption-Key:  accessory encrypts, controller decrypts

    package init(sharedSecret: Data) {
        let derived = HAPKeyDerivation.deriveSessionKeys(from: sharedSecret)
        // derived.writeKey = Control-Write (controller writes → accessory reads)
        // derived.readKey  = Control-Read  (accessory writes → controller reads)
        writeKey = derived.writeKey
        readKey = derived.readKey
    }

    /// Encrypt plaintext into a HAP session frame (HAP spec §5.5.5).
    /// Frame: [2-byte LE plaintext length N] [N-byte ciphertext] [16-byte Poly1305 tag]
    /// The 2-byte header is used as AAD so it is integrity-protected.
    package mutating func encryptFrame(_ plaintext: Data) throws -> Data {
        // 2-byte LE PLAINTEXT length — this is both the frame header and the AAD.
        let plaintextLength = UInt16(plaintext.count)
        var aad = Data(count: 2)
        aad[0] = UInt8(plaintextLength & 0xFF)
        aad[1] = UInt8(plaintextLength >> 8)

        let nonce = HAPEncryption.buildNonce(counter: writeCounter)
        let ciphertextAndTag = try HAPEncryption.encrypt(plaintext: plaintext, key: writeKey, nonce: nonce, aad: aad)
        writeCounter += 1

        var frame = aad
        frame.append(ciphertextAndTag)
        return frame
    }

    /// Decrypt a HAP session frame (HAP spec §5.5.5).
    /// Header = 2-byte LE plaintext length N; frame total = 2 + N + 16 bytes.
    package mutating func decryptFrame(_ frameData: Data) throws -> Data {
        guard frameData.count >= 2 else { throw HAPTestError.shortFrame }
        let plaintextLength = Int(frameData[0]) | (Int(frameData[1]) << 8)
        let totalFrameSize = 2 + plaintextLength + 16
        guard frameData.count >= totalFrameSize else { throw HAPTestError.shortFrame }

        let aad = frameData.prefix(2)
        let ciphertextAndTag = Data(frameData[2 ..< totalFrameSize])

        let nonce = HAPEncryption.buildNonce(counter: readCounter)
        let plaintext = try HAPEncryption.decrypt(ciphertext: ciphertextAndTag, key: readKey, nonce: nonce, aad: Data(aad))
        readCounter += 1
        return plaintext
    }
}

// MARK: - Test Error

package enum HAPTestError: Error {
    case missingTLVField
    case unexpectedState
    case pairingError
    case signatureVerificationFailed
    case shortFrame
    case connectionClosed
    case malformedResponse
}
