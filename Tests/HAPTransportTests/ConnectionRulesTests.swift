// ConnectionRulesTests.swift
// Copyright 2026 Monagle Pty Ltd

import Foundation
import Testing
import Crypto
import Synchronization
import HAPCore
import HAPCrypto
@testable import HAPTransport

// MARK: - Value coercion

@Suite("Characteristic value coercion")
struct ValueCoercionTests {

    @Test("bool accepts true/false and 0/1, nothing else")
    func bool() {
        #expect(HAPCharacteristicValue.bool(true).coerced(to: .bool) == .bool(true))
        #expect(HAPCharacteristicValue.uint8(1).coerced(to: .bool) == .bool(true))
        #expect(HAPCharacteristicValue.uint8(0).coerced(to: .bool) == .bool(false))
        #expect(HAPCharacteristicValue.uint8(2).coerced(to: .bool) == nil)
        #expect(HAPCharacteristicValue.string("true").coerced(to: .bool) == nil)
    }

    @Test("integer formats accept whole numbers in range")
    func integers() {
        #expect(HAPCharacteristicValue.uint8(1).coerced(to: .uint8) == .uint8(1))
        #expect(HAPCharacteristicValue.uint16(300).coerced(to: .uint8) == nil)
        #expect(HAPCharacteristicValue.float(22.0).coerced(to: .uint16) == .uint16(22))
        #expect(HAPCharacteristicValue.float(22.5).coerced(to: .uint16) == nil)
        #expect(HAPCharacteristicValue.int32(-1).coerced(to: .uint32) == nil)
        #expect(HAPCharacteristicValue.int32(-1).coerced(to: .int) == .int32(-1))
        #expect(HAPCharacteristicValue.float(1e12).coerced(to: .int) == nil)
        #expect(HAPCharacteristicValue.float(.infinity).coerced(to: .int) == nil)
    }

    @Test("float accepts any finite number")
    func float() {
        #expect(HAPCharacteristicValue.uint8(22).coerced(to: .float) == .float(22))
        #expect(HAPCharacteristicValue.float(21.5).coerced(to: .float) == .float(21.5))
        #expect(HAPCharacteristicValue.float(.nan).coerced(to: .float) == nil)
        #expect(HAPCharacteristicValue.string("22").coerced(to: .float) == nil)
    }

    @Test("a write the characteristic's format can't hold changes nothing")
    func bridgeRejects() async throws {
        let bridge = HAPBridge(info: AccessoryInfo(name: "B", manufacturer: "A", model: "M", serialNumber: "1", firmwareRevision: "1"))
        let aid = await bridge.addAccessory(
            info: AccessoryInfo(name: "G", manufacturer: "A", model: "M", serialNumber: "2", firmwareRevision: "1"),
            services: [.garageDoorOpener(startIID: 1)]
        )
        let iid = try #require(await bridge.accessoryDatabase().first { $0.aid == aid }?
            .services.flatMap(\.characteristics).first { $0.type == .targetDoorState }?.iid)
        let calls = Mutex(0)
        await bridge.registerWriteHandler(aid: aid, iid: iid) { _ in calls.withLock { $0 += 1 } }

        await #expect(throws: HAPError.invalidValue) {
            try await bridge.writeCharacteristic(aid: aid, iid: iid, value: .uint16(300))
        }
        try await bridge.writeCharacteristic(aid: aid, iid: iid, value: .bool(false))
        #expect(await bridge.readCharacteristic(aid: aid, iid: iid) == .uint8(0))
        #expect(calls.withLock { $0 } == 1)
    }
}

// MARK: - Session framing

@Suite("Session framing")
struct SessionFramingTests {

    @Test("plaintext over 1024 bytes is split into frames, without limit on the total")
    func splitsFrames() throws {
        let key = SymmetricKey(size: .bits256)
        var sender = HAPSessionCipher(readKey: key, writeKey: key)
        var receiver = HAPSessionCipher(readKey: key, writeKey: key)
        let plaintext = Data((0 ..< 70_000).map { UInt8(truncatingIfNeeded: $0) })

        var wire = try sender.encrypt(plaintext)
        var frames: [Data] = []
        while let frame = try receiver.decryptFrame(from: &wire) { frames.append(frame) }

        #expect(wire.isEmpty)
        #expect(frames.count == 69)
        #expect(frames.allSatisfy { $0.count <= 1024 })
        #expect(frames.reduce(Data(), +) == plaintext)
    }
}

// MARK: - Registry

@Suite("Connection registry")
struct ConnectionRegistryTests {

    private func makeRegistry() -> HAPConnectionRegistry {
        HAPConnectionRegistry(
            configuration: HAPConnectionConfiguration(
                bridge: HAPBridge(info: AccessoryInfo(name: "B", manufacturer: "A", model: "M", serialNumber: "1", firmwareRevision: "1")),
                setupCode: "123-45-679",
                identity: HAPIdentity(),
                pairingStore: InMemoryPairingStore(),
                deviceID: "AA:BB:CC:DD:EE:FF"
            ),
            logger: .init(label: "hap.test")
        )
    }

    @Test("a connection accepted after closeAll is closed at once; reopen accepts again")
    func closedRegistry() async {
        let registry = makeRegistry()
        await registry.closeAll()

        let closes = Mutex(0)
        _ = registry.open(send: { _ in }, close: { closes.withLock { $0 += 1 } })
        #expect(closes.withLock { $0 } == 1)
        #expect(registry.count == 0)

        registry.reopen()
        _ = registry.open(send: { _ in }, close: { closes.withLock { $0 += 1 } })
        #expect(closes.withLock { $0 } == 1)
        #expect(registry.count == 1)
    }

    @Test("a subscription for a removed connection is ignored")
    func lateSubscription() async {
        let registry = makeRegistry()
        let connection = registry.open(send: { _ in }, close: {})
        await registry.remove(connection.id)

        let bridge = registry.configuration.bridge
        await bridge.subscribe(connectionID: connection.id, aid: 1, iid: 2)
        #expect(await bridge.subscribers(aid: 1, iid: 2).isEmpty)
    }

    @Test("before pair-verify a non-pairing request gets 470 and nothing else happens")
    func plaintextGate() async {
        let sent = Mutex<[Data]>([])
        let registry = makeRegistry()
        let connection = registry.open(send: { data in sent.withLock { $0.append(data) } }, close: {})
        await connection.receive(Data("GET /accessories HTTP/1.1\r\n\r\nPUT /characteristics HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}".utf8))
        let responses = sent.withLock { $0 }.map { String(decoding: $0, as: UTF8.self) }
        #expect(responses.count == 2)
        #expect(responses.allSatisfy { $0.hasPrefix("HTTP/1.1 470 ") })
    }
}
