// HAPServerSecurityTests.swift
// Copyright 2026 Monagle Pty Ltd

import Foundation
import Testing
import HAPCore
import HAPCrypto
import HAPTransport
import HAPTestSupport

// MARK: - HAPServerSecurityTests

/// Who may do what, and when: unencrypted requests, pair-setup's limits, and
/// /pairings permissions. Every test runs on every transport.
@Suite("HAP server access rules", .timeLimit(.minutes(1)))
struct HAPServerSecurityTests {

    // MARK: - Before pair-verify

    @Test("before pair-verify only pairing requests are handled; others get 470 and change nothing", arguments: Transport.allCases)
    func plaintextRequestsRefused(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            let admin = HAPControllerSimulator(pairingID: "Admin")
            _ = try await fixture.pair(as: admin)
            let controller = try await fixture.connect(as: admin)

            let accessories = try await controller.plainRequest("GET", "/accessories")
            let write = try await controller.plainRequest(
                "PUT", "/characteristics",
                body: try JSONSerialization.data(withJSONObject: [
                    "characteristics": [["aid": fixture.switchAID, "iid": fixture.onIID, "value": true, "ev": true]],
                ]),
                contentType: "application/hap+json"
            )
            let stranger = HAPControllerSimulator(pairingID: "Stranger")
            let pairings = try await controller.plainRequest(
                "POST", "/pairings",
                body: Self.addPairingBody(stranger, admin: true),
                contentType: "application/pairing+tlv8"
            )
            // The connection still works for pairing after the refusals.
            try await controller.pairVerify(accessoryLTPK: fixture.identity.publicKeyData)
            await controller.close()

            #expect(accessories.status == 470 && accessories.body.isEmpty)
            #expect(write.status == 470)
            #expect(pairings.status == 470)
            #expect(await fixture.bridge.readCharacteristic(aid: fixture.switchAID, iid: fixture.onIID) == .bool(false))
            #expect(await fixture.bridge.subscribers(aid: fixture.switchAID, iid: fixture.onIID).isEmpty)
            #expect(await fixture.pairingStore.publicKey(for: "Stranger") == nil)
        }
    }

    // MARK: - Pair-setup

    @Test("pair-setup on a paired accessory gets kTLVError_Unavailable", arguments: Transport.allCases)
    func pairSetupWhenPaired(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            _ = try await fixture.pair(as: HAPControllerSimulator(pairingID: "Admin"))
            let second = try await fixture.connect(as: HAPControllerSimulator(pairingID: "Second"))
            let m2 = try await second.postTLV("/pair-setup", second.simulator.buildM1())
            await second.close()
            #expect(try HAPControllerSimulator.errorCode(in: m2) == TLV8ErrorCode.unavailable.rawValue)
            #expect(await fixture.pairingStore.publicKey(for: "Second") == nil)
        }
    }

    @Test("a second pair-setup while one is in progress gets kTLVError_Busy", arguments: Transport.allCases)
    func pairSetupBusy(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            let first = try await fixture.connect(as: HAPControllerSimulator(pairingID: "First"))
            let second = try await fixture.connect(as: HAPControllerSimulator(pairingID: "Second"))

            let firstM2 = try await first.postTLV("/pair-setup", first.simulator.buildM1())
            let secondM2 = try await second.postTLV("/pair-setup", second.simulator.buildM1())
            #expect(try HAPControllerSimulator.errorCode(in: firstM2) == nil)
            #expect(try HAPControllerSimulator.errorCode(in: secondM2) == TLV8ErrorCode.busy.rawValue)

            // Once the first connection goes away, another may pair.
            await first.close()
            await fixture.server.connections.waitUntilOpenConnections(atMost: 1)
            let third = try await fixture.connect(as: HAPControllerSimulator(pairingID: "Third"))
            _ = try await third.pairSetup(setupCode: ServerFixture.setupCode)
            await third.close()
            await second.close()
            #expect(await fixture.pairingStore.isPaired)
        }
    }

    @Test("a wrong setup code counts as a failed attempt; after 100, kTLVError_MaxTries", arguments: Transport.allCases)
    func pairSetupMaxTries(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            let gate = fixture.server.connections.pairSetupGate
            let controller = try await fixture.connect()
            await #expect(throws: HAPTestError.pairingError) {
                _ = try await controller.pairSetup(setupCode: "111-22-333")
            }
            await controller.close()
            #expect(gate.failures == 1)

            // The other 99, without 99 SRP exchanges.
            for _ in 1 ..< PairSetupGate.maximumFailures { gate.fail(connectionID: -1) }
            let last = try await fixture.connect()
            let m2 = try await last.postTLV("/pair-setup", last.simulator.buildM1())
            await last.close()
            #expect(try HAPControllerSimulator.errorCode(in: m2) == TLV8ErrorCode.maxTries.rawValue)
        }
    }

    @Test("pair-setup alone re-advertises with sf=0", arguments: Transport.allCases)
    func pairSetupReAdvertises(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            let first = try await fixture.discovery.waitForAdvertisement { _ in true }
            #expect(first.txtRecords["sf"] == "1")
            _ = try await fixture.pair()
            let paired = try await fixture.discovery.waitForAdvertisement { $0.txtRecords["sf"] == "0" }
            #expect(paired.port == fixture.port)
        }
    }

    // MARK: - /pairings

    @Test("an admin's add stores the permissions given, and list reports them", arguments: Transport.allCases)
    func addAndListPermissions(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            let admin = HAPControllerSimulator(pairingID: "Admin")
            _ = try await fixture.pair(as: admin)
            let controller = try await fixture.verifiedController(admin)

            let guest = HAPControllerSimulator(pairingID: "Guest")
            let added = try await controller.requestTLV("/pairings", Self.addPairingBody(guest, admin: false))
            let listed = try await controller.requestTLV("/pairings", Self.methodBody(5))
            await controller.close()

            #expect(try HAPControllerSimulator.errorCode(in: added.body) == nil)
            #expect(try await fixture.pairingStore.pairingRecord(for: "Guest")?.isAdmin == false)
            let permissions = try Self.listedPermissions(listed.body)
            #expect(permissions == ["Admin": 1, "Guest": 0])
        }
    }

    @Test("a non-admin may not add, remove or list pairings", arguments: Transport.allCases)
    func nonAdminRefused(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            _ = try await fixture.pair(as: HAPControllerSimulator(pairingID: "Admin"))
            let guest = HAPControllerSimulator(pairingID: "Guest")
            await fixture.pairingStore.store(controllerIdentifier: guest.pairingID, publicKey: guest.identity.publicKeyData, isAdmin: false)
            let controller = try await fixture.verifiedController(guest)

            let stranger = HAPControllerSimulator(pairingID: "Stranger")
            let add = try await controller.requestTLV("/pairings", Self.addPairingBody(stranger, admin: true))
            let remove = try await controller.requestTLV("/pairings", Self.removePairingBody("Admin"))
            let list = try await controller.requestTLV("/pairings", Self.methodBody(5))
            await controller.close()

            for response in [add, remove, list] {
                #expect(try HAPControllerSimulator.errorCode(in: response.body) == TLV8ErrorCode.authentication.rawValue)
            }
            #expect(await fixture.pairingStore.publicKey(for: "Stranger") == nil)
            #expect(await fixture.pairingStore.publicKey(for: "Admin") != nil)
        }
    }

    @Test("adding an existing identifier with another key is an error", arguments: Transport.allCases)
    func addConflictingKey(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            let admin = HAPControllerSimulator(pairingID: "Admin")
            _ = try await fixture.pair(as: admin)
            let controller = try await fixture.verifiedController(admin)

            let impostor = HAPControllerSimulator(pairingID: "Admin")
            let response = try await controller.requestTLV("/pairings", Self.addPairingBody(impostor, admin: true))
            await controller.close()

            #expect(try HAPControllerSimulator.errorCode(in: response.body) == TLV8ErrorCode.unknown.rawValue)
            #expect(await fixture.pairingStore.publicKey(for: "Admin") == admin.identity.publicKeyData)
        }
    }

    @Test("removing a pairing closes that controller's open connections", arguments: Transport.allCases)
    func removeClosesConnections(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            let admin = HAPControllerSimulator(pairingID: "Admin")
            _ = try await fixture.pair(as: admin)
            let guest = HAPControllerSimulator(pairingID: "Guest")
            await fixture.pairingStore.store(controllerIdentifier: guest.pairingID, publicKey: guest.identity.publicKeyData, isAdmin: false)

            let adminConnection = try await fixture.verifiedController(admin)
            let guestConnection = try await fixture.verifiedController(guest)

            let removed = try await adminConnection.requestTLV("/pairings", Self.removePairingBody("Guest"))
            #expect(try HAPControllerSimulator.errorCode(in: removed.body) == nil)
            await guestConnection.waitForClose()

            // The admin's own connection is untouched.
            #expect(try await adminConnection.request("GET", "/accessories").status == 200)
            await adminConnection.close()
            await guestConnection.close()
            #expect(await fixture.pairingStore.publicKey(for: "Guest") == nil)
        }
    }

    @Test("removing the last admin removes every pairing and closes every connection", arguments: Transport.allCases)
    func removeLastAdmin(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            let admin = HAPControllerSimulator(pairingID: "Admin")
            _ = try await fixture.pair(as: admin)
            let guest = HAPControllerSimulator(pairingID: "Guest")
            await fixture.pairingStore.store(controllerIdentifier: guest.pairingID, publicKey: guest.identity.publicKeyData, isAdmin: false)

            let adminConnection = try await fixture.verifiedController(admin)
            let guestConnection = try await fixture.verifiedController(guest)

            let removed = try await adminConnection.requestTLV("/pairings", Self.removePairingBody("Admin"))
            #expect(try HAPControllerSimulator.errorCode(in: removed.body) == nil)
            await adminConnection.waitForClose()
            await guestConnection.waitForClose()
            await adminConnection.close()
            await guestConnection.close()

            #expect(await !fixture.pairingStore.isPaired)
            // The first advertisement was unpaired; the purge brings a second.
            let unpaired = try await fixture.discovery.waitForAdvertisement(occurrence: 2) { $0.txtRecords["sf"] == "1" }
            #expect(unpaired.txtRecords["sf"] == "1")
        }
    }

    // MARK: - Helpers

    static func methodBody(_ method: UInt8) -> Data {
        TLV8.encode([
            (type: TLV8Type.state.rawValue, value: Data([1])),
            (type: TLV8Type.method.rawValue, value: Data([method])),
        ])
    }

    static func addPairingBody(_ controller: HAPControllerSimulator, admin: Bool) -> Data {
        TLV8.encode([
            (type: TLV8Type.state.rawValue, value: Data([1])),
            (type: TLV8Type.method.rawValue, value: Data([3])),
            (type: TLV8Type.identifier.rawValue, value: Data(controller.pairingID.utf8)),
            (type: TLV8Type.publicKey.rawValue, value: controller.identity.publicKeyData),
            (type: TLV8Type.permissions.rawValue, value: Data([admin ? 1 : 0])),
        ])
    }

    static func removePairingBody(_ identifier: String) -> Data {
        TLV8.encode([
            (type: TLV8Type.state.rawValue, value: Data([1])),
            (type: TLV8Type.method.rawValue, value: Data([4])),
            (type: TLV8Type.identifier.rawValue, value: Data(identifier.utf8)),
        ])
    }

    /// Identifier → permissions byte from a List Pairings response.
    static func listedPermissions(_ body: Data) throws -> [String: UInt8] {
        var result: [String: UInt8] = [:]
        var identifier: String?
        for item in try TLV8.decode(body) {
            if item.type == TLV8Type.identifier.rawValue {
                identifier = String(decoding: item.value, as: UTF8.self)
            } else if item.type == TLV8Type.permissions.rawValue, let identifier {
                result[identifier] = item.value.first
            }
        }
        return result
    }
}
