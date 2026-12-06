// PairingFlowTests.swift
// Copyright 2026 Monagle Pty Ltd

import Foundation
import Testing
import Crypto
import HAPCore
import HAPCrypto
import HAPTestSupport
@testable import HAPTransport

// MARK: - Test Infrastructure

private func makePairingComponents(setupCode: String = "03145154") -> (
    bridge: HAPBridge,
    identity: HAPIdentity,
    pairingStore: InMemoryPairingStore,
    pairingStateMachine: PairingStateMachine,
    pairVerifyStateMachine: PairVerifyStateMachine
) {
    let bridge = HAPBridge(info: AccessoryInfo(
        name: "Test Bridge",
        manufacturer: "Acumen",
        model: "Bridge1",
        serialNumber: "001",
        firmwareRevision: "1.0.0"
    ))
    let identity = HAPIdentity()
    let pairingStore = InMemoryPairingStore()
    let pairingStateMachine = PairingStateMachine(
        setupCode: setupCode,
        identity: identity,
        pairingStore: pairingStore,
        deviceID: "AA:BB:CC:DD:EE:FF"
    )
    let pairVerifyStateMachine = PairVerifyStateMachine(
        identity: identity,
        pairingStore: pairingStore,
        deviceID: "AA:BB:CC:DD:EE:FF"
    )
    return (bridge, identity, pairingStore, pairingStateMachine, pairVerifyStateMachine)
}

/// Runs a complete pair-setup exchange and returns the SRP session key.
private func runPairSetup(
    controller: HAPControllerSimulator,
    stateMachine: PairingStateMachine,
    setupCode: String = "03145154"
) async throws -> Data {
    // M1 → M2
    let m1 = controller.buildM1()
    let m2 = try await stateMachine.handleRequest(m1)

    // M3 → M4
    let (m3, _, sessionKey, serverProof) = try controller.buildM3(fromM2: m2, setupCode: setupCode)
    let m4 = try await stateMachine.handleRequest(m3)
    try controller.verifyM4(fromM4: m4, expectedServerProof: serverProof)

    // M5 → M6
    let m5 = try controller.buildM5(sessionKey: sessionKey)
    let m6 = try await stateMachine.handleRequest(m5)
    _ = try controller.verifyM6(fromM6: m6, sessionKey: sessionKey)

    return sessionKey
}

/// Runs a complete pair-verify exchange and returns the shared ECDH secret.
private func runPairVerify(
    controller: HAPControllerSimulator,
    stateMachine: PairVerifyStateMachine,
    accessoryLTPK: Data
) async throws -> Data {
    // M1 → M2
    let (m1, ephemeralPrivateKey) = controller.buildVerifyM1()
    let m2 = try await stateMachine.handleRequest(m1)

    // M3 → M4
    let (m3, sharedSecret) = try controller.buildVerifyM3(
        fromM2: m2,
        ephemeralPrivateKey: ephemeralPrivateKey,
        accessoryLTPK: accessoryLTPK
    )
    let m4 = try await stateMachine.handleRequest(m3)
    try controller.verifyM4(m4)

    return sharedSecret
}

// MARK: - Pair Setup Tests

@Suite("Pairing Flow Tests")
struct PairingFlowTests {

    @Test("pair-setup M1→M2 produces salt and server public key")
    func pairSetupM1M2() async throws {
        let (_, _, _, pairingStateMachine, _) = makePairingComponents()
        let controller = HAPControllerSimulator()

        let m1 = controller.buildM1()
        let m2 = try await pairingStateMachine.handleRequest(m1)
        let items = try TLV8.decode(m2)

        let state = items.first(where: { $0.type == TLV8Type.state.rawValue })?.value.first
        let publicKey = items.first(where: { $0.type == TLV8Type.publicKey.rawValue })?.value
        let salt = items.first(where: { $0.type == TLV8Type.salt.rawValue })?.value

        #expect(state == 0x02)
        #expect(publicKey?.count == 384)  // 3072-bit SRP key
        #expect(salt?.count == 16)
    }

    @Test("pair-setup M3→M4 accepts valid SRP proof")
    func pairSetupM3M4() async throws {
        let (_, _, _, pairingStateMachine, _) = makePairingComponents()
        let controller = HAPControllerSimulator()

        let m1 = controller.buildM1()
        let m2 = try await pairingStateMachine.handleRequest(m1)
        let (m3, _, _, _) = try controller.buildM3(fromM2: m2, setupCode: "03145154")
        let m4 = try await pairingStateMachine.handleRequest(m3)
        let items = try TLV8.decode(m4)

        let state = items.first(where: { $0.type == TLV8Type.state.rawValue })?.value.first
        #expect(state == 0x04)
        #expect(!items.contains(where: { $0.type == TLV8Type.error.rawValue }))
    }

    @Test("pair-setup M3 rejects wrong password")
    func pairSetupWrongPassword() async throws {
        let (_, _, _, pairingStateMachine, _) = makePairingComponents(setupCode: "03145154")
        let controller = HAPControllerSimulator()

        let m1 = controller.buildM1()
        let m2 = try await pairingStateMachine.handleRequest(m1)
        let (m3, _, _, _) = try controller.buildM3(fromM2: m2, setupCode: "99999999")  // Wrong code
        let m4 = try await pairingStateMachine.handleRequest(m3)
        let items = try TLV8.decode(m4)

        #expect(items.contains(where: { $0.type == TLV8Type.error.rawValue }))
    }

    @Test("pair-setup M5→M6 completes and stores controller pairing")
    func pairSetupM5M6() async throws {
        let (_, _, pairingStore, pairingStateMachine, _) = makePairingComponents()
        let controller = HAPControllerSimulator(pairingID: "TestController-001")

        _ = try await runPairSetup(
            controller: controller,
            stateMachine: pairingStateMachine
        )

        // Verify pairing was stored
        let storedKey = await pairingStore.publicKey(for: "TestController-001")
        #expect(storedKey == controller.identity.publicKeyData)
    }

    @Test("pair-setup M6 accessory signature verifies correctly")
    func pairSetupAccessorySignatureVerifies() async throws {
        let (_, identity, _, pairingStateMachine, _) = makePairingComponents()
        let controller = HAPControllerSimulator()

        let m1 = controller.buildM1()
        let m2 = try await pairingStateMachine.handleRequest(m1)
        let (m3, _, sessionKey, _) = try controller.buildM3(fromM2: m2, setupCode: "03145154")
        _ = try await pairingStateMachine.handleRequest(m3)
        let m5 = try controller.buildM5(sessionKey: sessionKey)
        let m6 = try await pairingStateMachine.handleRequest(m5)

        // verifyM6 throws on bad signature — succeeds without error means signature valid
        let accessoryLTPK = try controller.verifyM6(fromM6: m6, sessionKey: sessionKey)
        #expect(accessoryLTPK == identity.publicKeyData)
    }

    // MARK: - Pair Verify Tests

    @Test("pair-verify M1→M2 produces accessory ephemeral key and encrypted data")
    func pairVerifyM1M2() async throws {
        let (_, _, _, pairingStateMachine, pairVerifyStateMachine) = makePairingComponents()
        let controller = HAPControllerSimulator()

        // Must pair first
        _ = try await runPairSetup(controller: controller, stateMachine: pairingStateMachine)

        let (m1, _) = controller.buildVerifyM1()
        let m2 = try await pairVerifyStateMachine.handleRequest(m1)
        let items = try TLV8.decode(m2)

        let state = items.first(where: { $0.type == TLV8Type.state.rawValue })?.value.first
        let publicKey = items.first(where: { $0.type == TLV8Type.publicKey.rawValue })?.value
        let encryptedData = items.first(where: { $0.type == TLV8Type.encryptedData.rawValue })?.value

        #expect(state == 0x02)
        #expect(publicKey?.count == 32)  // Curve25519 key
        #expect(encryptedData != nil)
    }

    @Test("pair-verify M2 accessory signature verifies")
    func pairVerifyAccessorySignature() async throws {
        let (_, identity, _, pairingStateMachine, pairVerifyStateMachine) = makePairingComponents()
        let controller = HAPControllerSimulator()

        _ = try await runPairSetup(controller: controller, stateMachine: pairingStateMachine)

        let (m1, ephemeralPrivateKey) = controller.buildVerifyM1()
        let m2 = try await pairVerifyStateMachine.handleRequest(m1)

        // buildVerifyM3 internally verifies the accessory's M2 signature — it throws on failure
        let (_, _) = try controller.buildVerifyM3(
            fromM2: m2,
            ephemeralPrivateKey: ephemeralPrivateKey,
            accessoryLTPK: identity.publicKeyData
        )
    }

    @Test("pair-verify M3 with unknown controller is rejected")
    func pairVerifyUnknownController() async throws {
        let (_, identity, _, _, pairVerifyStateMachine) = makePairingComponents()
        // Controller was never paired — not in pairing store
        let controller = HAPControllerSimulator(pairingID: "UnknownController")

        let (m1, ephemeralPrivateKey) = controller.buildVerifyM1()
        let m2 = try await pairVerifyStateMachine.handleRequest(m1)

        // Build M3 manually (even though identity would fail lookup)
        let (m3, _) = try controller.buildVerifyM3(
            fromM2: m2,
            ephemeralPrivateKey: ephemeralPrivateKey,
            accessoryLTPK: identity.publicKeyData
        )
        let m4 = try await pairVerifyStateMachine.handleRequest(m3)
        let items = try TLV8.decode(m4)

        #expect(items.contains(where: { $0.type == TLV8Type.error.rawValue }))
    }

    @Test("pair-verify M4 confirms successful verification")
    func pairVerifyM4Success() async throws {
        let (_, identity, _, pairingStateMachine, pairVerifyStateMachine) = makePairingComponents()
        let controller = HAPControllerSimulator()

        _ = try await runPairSetup(controller: controller, stateMachine: pairingStateMachine)
        _ = try await runPairVerify(
            controller: controller,
            stateMachine: pairVerifyStateMachine,
            accessoryLTPK: identity.publicKeyData
        )
        // If we reached here without throwing, M4 was state=4 with no error
    }

    @Test("pair-verify produces session keys after M4")
    func pairVerifySessionKeys() async throws {
        let (_, identity, _, pairingStateMachine, pairVerifyStateMachine) = makePairingComponents()
        let controller = HAPControllerSimulator()

        _ = try await runPairSetup(controller: controller, stateMachine: pairingStateMachine)
        _ = try await runPairVerify(
            controller: controller,
            stateMachine: pairVerifyStateMachine,
            accessoryLTPK: identity.publicKeyData
        )

        let keys = await pairVerifyStateMachine.sessionKeys()
        #expect(keys != nil)
    }

    // MARK: - Session Encryption Tests

    @Test("controller and accessory derive matching session keys")
    func sessionKeyAgreement() async throws {
        let (_, identity, _, pairingStateMachine, pairVerifyStateMachine) = makePairingComponents()
        let controller = HAPControllerSimulator()

        _ = try await runPairSetup(controller: controller, stateMachine: pairingStateMachine)
        let sharedSecret = try await runPairVerify(
            controller: controller,
            stateMachine: pairVerifyStateMachine,
            accessoryLTPK: identity.publicKeyData
        )

        let controllerSession = ControllerSession(sharedSecret: sharedSecret)
        let accessoryKeys = await pairVerifyStateMachine.sessionKeys()!

        // Controller's writeKey (Control-Write) == Accessory's readKey
        // Controller's readKey  (Control-Read)  == Accessory's writeKey
        let derived = HAPKeyDerivation.deriveSessionKeys(from: sharedSecret)
        #expect(controllerSession.writeKey == derived.writeKey)
        #expect(controllerSession.readKey == derived.readKey)
        #expect(accessoryKeys.readKey == derived.writeKey)
        #expect(accessoryKeys.writeKey == derived.readKey)
    }

    @Test("controller-encrypted frame decrypts correctly via accessory session")
    func sessionEncryptionRoundTrip() async throws {
        let (_, identity, _, pairingStateMachine, pairVerifyStateMachine) = makePairingComponents()
        let controller = HAPControllerSimulator()

        _ = try await runPairSetup(controller: controller, stateMachine: pairingStateMachine)
        let sharedSecret = try await runPairVerify(
            controller: controller,
            stateMachine: pairVerifyStateMachine,
            accessoryLTPK: identity.publicKeyData
        )

        var controllerSession = ControllerSession(sharedSecret: sharedSecret)
        let accessoryKeys = await pairVerifyStateMachine.sessionKeys()!
        let accessorySession = HAPSession()
        await accessorySession.establishSession(
            readKey: accessoryKeys.readKey,
            writeKey: accessoryKeys.writeKey
        )

        // Controller encrypts a message
        let plaintext = Data("GET /accessories HTTP/1.1\r\n\r\n".utf8)
        let frame = try controllerSession.encryptFrame(plaintext)

        // Accessory decrypts
        var buffer = frame
        let decrypted = try await accessorySession.decryptFrame(from: &buffer)
        #expect(decrypted == plaintext)
        #expect(buffer.isEmpty)
    }

    @Test("accessory-encrypted response decrypts correctly via controller session")
    func sessionResponseRoundTrip() async throws {
        let (_, identity, _, pairingStateMachine, pairVerifyStateMachine) = makePairingComponents()
        let controller = HAPControllerSimulator()

        _ = try await runPairSetup(controller: controller, stateMachine: pairingStateMachine)
        let sharedSecret = try await runPairVerify(
            controller: controller,
            stateMachine: pairVerifyStateMachine,
            accessoryLTPK: identity.publicKeyData
        )

        var controllerSession = ControllerSession(sharedSecret: sharedSecret)
        let accessoryKeys = await pairVerifyStateMachine.sessionKeys()!
        let accessorySession = HAPSession()
        await accessorySession.establishSession(
            readKey: accessoryKeys.readKey,
            writeKey: accessoryKeys.writeKey
        )

        // Accessory encrypts a response
        let response = Data("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".utf8)
        let frame = try await accessorySession.encrypt(response)

        // Controller decrypts
        let decrypted = try controllerSession.decryptFrame(frame)
        #expect(decrypted == response)
    }

    // MARK: - End-to-End: GET /accessories over encrypted session

    @Test("GET /accessories over encrypted HAP session returns valid JSON")
    func getAccessoriesEncrypted() async throws {
        let setupCode = "03145154"
        let (bridge, identity, pairingStore, pairingStateMachine, pairVerifyStateMachine) = makePairingComponents(setupCode: setupCode)
        let controller = HAPControllerSimulator()

        // 1. Full pair-setup
        _ = try await runPairSetup(
            controller: controller,
            stateMachine: pairingStateMachine,
            setupCode: setupCode
        )

        // 2. Full pair-verify
        let sharedSecret = try await runPairVerify(
            controller: controller,
            stateMachine: pairVerifyStateMachine,
            accessoryLTPK: identity.publicKeyData
        )

        // 3. Establish sessions
        var controllerSession = ControllerSession(sharedSecret: sharedSecret)
        let accessoryKeys = await pairVerifyStateMachine.sessionKeys()!
        let accessorySession = HAPSession()
        await accessorySession.establishSession(
            readKey: accessoryKeys.readKey,
            writeKey: accessoryKeys.writeKey
        )

        // 4. Build CharacteristicProtocol
        let charProtocol = CharacteristicProtocol(
            bridge: bridge,
            pairingStateMachine: pairingStateMachine,
            pairVerifyStateMachine: pairVerifyStateMachine,
            pairingStore: pairingStore,
            identity: identity
        )

        // 5. Controller sends encrypted GET /accessories request
        let requestBytes = Data("GET /accessories HTTP/1.1\r\nHost: localhost\r\n\r\n".utf8)
        let encryptedRequest = try controllerSession.encryptFrame(requestBytes)

        // 6. Accessory decrypts
        var requestBuffer = encryptedRequest
        guard let decryptedRequest = try await accessorySession.decryptFrame(from: &requestBuffer) else {
            Issue.record("Accessory failed to decrypt request frame")
            return
        }
        #expect(requestBuffer.isEmpty)

        // 7. Parse and dispatch the HTTP request
        guard let httpRequest = HTTPProtocol.parseRequest(from: decryptedRequest) else {
            Issue.record("Failed to parse HTTP request")
            return
        }
        let httpResponse = try await charProtocol.handleRequest(httpRequest)

        // 8. Accessory encrypts the response
        var responseBytes = Data("HTTP/1.1 200 OK\r\nContent-Type: application/hap+json\r\nContent-Length: \(httpResponse.body.count)\r\n\r\n".utf8)
        responseBytes.append(httpResponse.body)
        let encryptedResponse = try await accessorySession.encrypt(responseBytes)

        // 9. Controller decrypts
        let decryptedResponse = try controllerSession.decryptFrame(encryptedResponse)

        // 10. Parse JSON from the response body
        // Find the body start (after blank line in HTTP response)
        let separator = Data("\r\n\r\n".utf8)
        var bodyData: Data? = nil
        if let separatorRange = decryptedResponse.range(of: separator) {
            bodyData = decryptedResponse[separatorRange.upperBound...]
        }
        #expect(bodyData != nil)

        let json = try JSONSerialization.jsonObject(with: bodyData!) as? [String: Any]
        #expect(json != nil)
        let accessories = json?["accessories"] as? [[String: Any]]
        #expect(accessories != nil)
        #expect((accessories?.count ?? 0) >= 1)  // At least the bridge itself

        // 11. Verify services have IIDs in JSON
        for accessory in accessories! {
            let services = accessory["services"] as? [[String: Any]]
            #expect(services != nil)
            for service in services ?? [] {
                #expect(service["iid"] != nil, "Service missing iid in accessory JSON")
                #expect(service["type"] != nil)
                #expect(service["characteristics"] != nil)
            }
        }
    }

    // MARK: - Frame Format

    @Test("HAP session frame uses plaintext length header + AAD (spec §5.5.5 compatibility)")
    func sessionFrameFormatSpec() async throws {
        let (_, identity, _, pairingStateMachine, pairVerifyStateMachine) = makePairingComponents()
        let controller = HAPControllerSimulator()

        _ = try await runPairSetup(controller: controller, stateMachine: pairingStateMachine)
        let sharedSecret = try await runPairVerify(
            controller: controller,
            stateMachine: pairVerifyStateMachine,
            accessoryLTPK: identity.publicKeyData
        )

        var controllerSession = ControllerSession(sharedSecret: sharedSecret)
        let accessoryKeys = await pairVerifyStateMachine.sessionKeys()!
        let accessorySession = HAPSession()
        await accessorySession.establishSession(
            readKey: accessoryKeys.readKey,
            writeKey: accessoryKeys.writeKey
        )

        // Encrypt a known-length plaintext
        let plaintext = Data("Hello HAP".utf8)           // 9 bytes
        let frame = try controllerSession.encryptFrame(plaintext)

        // HAP spec §5.5.5: header = 2-byte LE PLAINTEXT length (9 = 0x09 0x00)
        // Total frame = 2 + 9 + 16 = 27 bytes
        #expect(frame.count == 27, "Frame must be 2 (header) + 9 (ciphertext) + 16 (tag)")
        #expect(frame[0] == 0x09, "Header low byte = plaintext length (9)")
        #expect(frame[1] == 0x00, "Header high byte = 0 (length < 256)")

        // Accessory can decrypt it
        var buffer = frame
        let decrypted = try await accessorySession.decryptFrame(from: &buffer)
        #expect(decrypted == plaintext)
        #expect(buffer.isEmpty, "Entire frame must be consumed")

        // Verify the inverse direction
        let responseFrame = try await accessorySession.encrypt(plaintext)
        #expect(responseFrame.count == 27)
        #expect(responseFrame[0] == 0x09)
        #expect(responseFrame[1] == 0x00)
        let decryptedResponse = try controllerSession.decryptFrame(responseFrame)
        #expect(decryptedResponse == plaintext)
    }

    // MARK: - Multiple Messages — Counter Increment

    @Test("session counters increment correctly across multiple messages")
    func sessionCounterIncrement() async throws {
        let (_, identity, _, pairingStateMachine, pairVerifyStateMachine) = makePairingComponents()
        let controller = HAPControllerSimulator()

        _ = try await runPairSetup(controller: controller, stateMachine: pairingStateMachine)
        let sharedSecret = try await runPairVerify(
            controller: controller,
            stateMachine: pairVerifyStateMachine,
            accessoryLTPK: identity.publicKeyData
        )

        var controllerSession = ControllerSession(sharedSecret: sharedSecret)
        let accessoryKeys = await pairVerifyStateMachine.sessionKeys()!
        let accessorySession = HAPSession()
        await accessorySession.establishSession(
            readKey: accessoryKeys.readKey,
            writeKey: accessoryKeys.writeKey
        )

        // Send 3 messages in sequence
        for i in 0 ..< 3 {
            let plaintext = Data("Message \(i)".utf8)
            let frame = try controllerSession.encryptFrame(plaintext)
            var buffer = frame
            let decrypted = try await accessorySession.decryptFrame(from: &buffer)
            #expect(decrypted == plaintext)
        }

        // And 3 responses in the other direction
        for i in 0 ..< 3 {
            let response = Data("Response \(i)".utf8)
            let frame = try await accessorySession.encrypt(response)
            let decrypted = try controllerSession.decryptFrame(frame)
            #expect(decrypted == response)
        }
    }
}
