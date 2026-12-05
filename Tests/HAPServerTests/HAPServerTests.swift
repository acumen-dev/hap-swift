// HAPServerTests.swift
// Copyright 2026 Monagle Pty Ltd

import Foundation
import Testing
import HAPCore
import HAPCrypto
import HAPTransport
import HAPTestSupport

// MARK: - HAPServerTests

/// Each test runs against every TCP transport available on the platform, on
/// 127.0.0.1 with a system-chosen port and a discovery fake (nothing is advertised).
@Suite("HAP server over TCP", .timeLimit(.minutes(1)))
struct HAPServerTests {

    @Test("pair-setup stores the controller's pairing", arguments: Transport.allCases)
    func pairSetup(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            let simulator = HAPControllerSimulator(pairingID: "Controller-A")
            let accessoryLTPK = try await fixture.pair(as: simulator)

            #expect(accessoryLTPK == fixture.identity.publicKeyData)
            #expect(await fixture.pairingStore.publicKey(for: "Controller-A") == simulator.identity.publicKeyData)
        }
    }

    @Test("pair-setup with the wrong setup code stores nothing", arguments: Transport.allCases)
    func pairSetupWrongCode(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            let controller = try await fixture.connect()
            await #expect(throws: (any Error).self) {
                _ = try await controller.pairSetup(setupCode: "111-11-111")
            }
            await controller.close()
            #expect(await !fixture.pairingStore.isPaired)
        }
    }

    @Test("pair-verify encrypts the connection and GET /accessories answers", arguments: Transport.allCases)
    func pairVerifyAndGetAccessories(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            let simulator = HAPControllerSimulator()
            _ = try await fixture.pair(as: simulator)

            let controller = try await fixture.verifiedController(simulator)
            let response = try await controller.request("GET", "/accessories")
            await controller.close()

            #expect(response.status == 200)
            #expect(response.headers["content-type"] == "application/hap+json")
            let accessories = try #require(response.json?["accessories"] as? [[String: Any]])
            let aids = accessories.compactMap { ($0["aid"] as? NSNumber)?.uint64Value }
            #expect(aids == [1, fixture.switchAID])
        }
    }

    @Test("GET /accessories serves every accessory with its metadata", arguments: Transport.allCases)
    func accessoryDatabase(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            let services: [[HAPService]] = [
                [.garageDoorOpener(startIID: 1)],
                [.lightbulb(startIID: 1, supportsColorTemperature: true, supportsColor: true)],
                [.thermostat(startIID: 1)],
                [.doorLock(startIID: 1)],
                [.windowCovering(startIID: 1)],
                [.temperatureSensor(startIID: 1), .humiditySensor(startIID: 1)],
            ]
            var expectedAIDs: [UInt64] = [1, fixture.switchAID]
            for (index, accessoryServices) in services.enumerated() {
                expectedAIDs.append(await fixture.bridge.addAccessory(
                    info: AccessoryInfo(
                        name: "Accessory \(index)", manufacturer: "Acumen", model: "M",
                        serialNumber: "S\(index)", firmwareRevision: "1.0"
                    ),
                    services: accessoryServices
                ))
            }
            let database = await fixture.bridge.accessoryDatabase()
            let simulator = HAPControllerSimulator()
            _ = try await fixture.pair(as: simulator)
            let controller = try await fixture.verifiedController(simulator)
            let response = try await controller.request("GET", "/accessories")
            await controller.close()

            let accessories = try #require(response.json?["accessories"] as? [[String: Any]])
            #expect(accessories.compactMap { ($0["aid"] as? NSNumber)?.uint64Value } == expectedAIDs)

            // Every characteristic arrives, with the metadata it was declared with.
            let served = accessories.flatMap { accessory -> [[String: Any]] in
                ((accessory["services"] as? [[String: Any]]) ?? [])
                    .flatMap { ($0["characteristics"] as? [[String: Any]]) ?? [] }
            }
            let declared = database.flatMap(\.services).flatMap(\.characteristics)
            #expect(served.count == declared.count)
            #expect(declared.contains { $0.unit != nil } && declared.contains { $0.minValue != nil })
            #expect(served.filter { $0["unit"] != nil }.count == declared.filter { $0.unit != nil }.count)
            #expect(served.filter { $0["minValue"] != nil }.count == declared.filter { $0.minValue != nil }.count)
            #expect(served.filter { $0["maxValue"] != nil }.count == declared.filter { $0.maxValue != nil }.count)
            #expect(served.filter { $0["valid-values"] != nil }.count == declared.filter { $0.validValues != nil }.count)
            #expect(served.allSatisfy { $0["perms"] is [Any] && $0["format"] is String && $0["type"] is String })
        }
    }

    @Test("pair-verify accepts a controller paired before the server started", arguments: Transport.allCases)
    func existingPairing(_ transport: Transport) async throws {
        // A pairing made against an earlier server (another process, another
        // platform) is just an identity plus stored controller keys.
        let identity = HAPIdentity()
        let pairingStore = InMemoryPairingStore()
        let simulator = HAPControllerSimulator(pairingID: "Earlier-Controller")
        await pairingStore.store(controllerIdentifier: simulator.pairingID, publicKey: simulator.identity.publicKeyData)

        try await ServerFixture.with(transport, identity: identity, pairingStore: pairingStore) { fixture in
            let advert = try await fixture.discovery.waitForAdvertisement { _ in true }
            #expect(advert.txtRecords["sf"] == "0")
            #expect(advert.txtRecords["id"] == ServerFixture.deviceID)

            let controller = try await fixture.verifiedController(simulator)
            let response = try await controller.request("GET", "/characteristics?id=\(fixture.switchAID).\(fixture.onIID)")
            await controller.close()
            #expect(response.status == 200)
        }
    }

    @Test("pair-verify refuses a controller that never paired", arguments: Transport.allCases)
    func unknownController(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            _ = try await fixture.pair()
            let controller = try await fixture.connect(as: HAPControllerSimulator(pairingID: "Stranger"))
            await #expect(throws: HAPTestError.pairingError) {
                try await controller.pairVerify(accessoryLTPK: fixture.identity.publicKeyData)
            }
            await controller.close()
        }
    }

    @Test("a characteristic write reaches the bridge's write handler", arguments: Transport.allCases)
    func characteristicWrite(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            let written = WrittenValues()
            await fixture.bridge.registerWriteHandler(aid: fixture.switchAID, iid: fixture.onIID) { value in
                await written.append(value)
            }
            let simulator = HAPControllerSimulator()
            _ = try await fixture.pair(as: simulator)
            let controller = try await fixture.verifiedController(simulator)

            let response = try await controller.request("PUT", "/characteristics", json: [
                "characteristics": [["aid": fixture.switchAID, "iid": fixture.onIID, "value": true]],
            ])
            let read = try await controller.request("GET", "/characteristics?id=\(fixture.switchAID).\(fixture.onIID)")
            await controller.close()

            #expect(response.status == 204)
            #expect(await written.values == [.bool(true)])
            #expect(await fixture.bridge.readCharacteristic(aid: fixture.switchAID, iid: fixture.onIID) == .bool(true))
            let characteristic = try #require((read.json?["characteristics"] as? [[String: Any]])?.first)
            #expect((characteristic["value"] as? NSNumber)?.boolValue == true)
        }
    }

    @Test("a garage door target write of 0 or 1 arrives as uint8, not bool", arguments: Transport.allCases)
    func garageDoorTargetWrite(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            let aid = await fixture.bridge.addAccessory(
                info: AccessoryInfo(
                    name: "Garage", manufacturer: "Acumen", model: "G",
                    serialNumber: "003", firmwareRevision: "1.0"
                ),
                services: [.garageDoorOpener(startIID: 1)]
            )
            let targetIID = try #require(await fixture.bridge.accessoryDatabase()
                .first { $0.aid == aid }?
                .services.flatMap(\.characteristics)
                .first { $0.type == .targetDoorState }?
                .iid)
            let written = WrittenValues()
            await fixture.bridge.registerWriteHandler(aid: aid, iid: targetIID) { value in
                await written.append(value)
            }
            let simulator = HAPControllerSimulator()
            _ = try await fixture.pair(as: simulator)
            let controller = try await fixture.verifiedController(simulator)

            for target in [0, 1] {
                let response = try await controller.request("PUT", "/characteristics", json: [
                    "characteristics": [["aid": aid, "iid": targetIID, "value": target]],
                ])
                #expect(response.status == 204)
            }
            let read = try await controller.request("GET", "/characteristics?id=\(aid).\(targetIID)")
            await controller.close()

            #expect(await written.values == [.uint8(0), .uint8(1)])
            // Read back as the number 1, not the boolean true.
            let body = String(decoding: read.body, as: UTF8.self)
            #expect(body.contains(#""value":1"#))
        }
    }

    @Test("a subscribed controller is sent an EVENT when the value changes", arguments: Transport.allCases)
    func eventSubscription(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            let simulator = HAPControllerSimulator()
            _ = try await fixture.pair(as: simulator)
            let controller = try await fixture.verifiedController(simulator)

            let subscribe = try await controller.request("PUT", "/characteristics", json: [
                "characteristics": [["aid": fixture.switchAID, "iid": fixture.onIID, "ev": true]],
            ])
            #expect(subscribe.status == 204)

            await fixture.bridge.updateCharacteristic(aid: fixture.switchAID, iid: fixture.onIID, value: .bool(true))
            let event = try await controller.nextEvent()

            // The session survives an event: the next request still decrypts.
            let after = try await controller.request("GET", "/accessories")
            await controller.close()

            #expect(event.status == 200)
            let characteristic = try #require((event.json?["characteristics"] as? [[String: Any]])?.first)
            #expect((characteristic["aid"] as? NSNumber)?.uint64Value == fixture.switchAID)
            #expect((characteristic["iid"] as? NSNumber)?.uint64Value == fixture.onIID)
            #expect((characteristic["value"] as? NSNumber)?.boolValue == true)
            #expect(after.status == 200)
        }
    }

    @Test("two controllers hold encrypted sessions at once and both receive events", arguments: Transport.allCases)
    func concurrentSessions(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            let first = HAPControllerSimulator(pairingID: "Controller-A")
            let second = HAPControllerSimulator(pairingID: "Controller-B")
            _ = try await fixture.pair(as: first)
            await fixture.pairingStore.store(
                controllerIdentifier: second.pairingID, publicKey: second.identity.publicKeyData
            )

            // Each controller runs in its own task; the parent changes the value
            // once both have subscribed.
            let (subscribed, subscribedContinuation) = AsyncStream.makeStream(of: Void.self)
            let results = try await withThrowingTaskGroup(of: [Int].self) { group in
                for simulator in [first, second] {
                    group.addTask {
                        let controller = try await fixture.verifiedController(simulator)
                        do {
                            let subscribe = try await controller.request("PUT", "/characteristics", json: [
                                "characteristics": [["aid": fixture.switchAID, "iid": fixture.onIID, "ev": true]],
                            ])
                            subscribedContinuation.yield()
                            let event = try await controller.nextEvent()
                            let accessories = try await controller.request("GET", "/accessories")
                            await controller.close()
                            return [subscribe.status, event.status, accessories.status]
                        } catch {
                            // Don't leave the parent waiting for a subscription that won't come.
                            subscribedContinuation.finish()
                            await controller.close()
                            throw error
                        }
                    }
                }

                var waiting = 2
                for await _ in subscribed {
                    waiting -= 1
                    if waiting == 0 { break }
                }
                await fixture.bridge.updateCharacteristic(aid: fixture.switchAID, iid: fixture.onIID, value: .bool(true))

                var results: [[Int]] = []
                for try await result in group { results.append(result) }
                return results
            }

            #expect(results == [[204, 200, 200], [204, 200, 200]])
        }
    }

    @Test("a connection that closes loses its event subscriptions", arguments: Transport.allCases)
    func closedConnectionUnsubscribes(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            let simulator = HAPControllerSimulator()
            _ = try await fixture.pair(as: simulator)

            let gone = try await fixture.verifiedController(simulator)
            _ = try await gone.request("PUT", "/characteristics", json: [
                "characteristics": [["aid": fixture.switchAID, "iid": fixture.onIID, "ev": true]],
            ])
            let subscribed = await fixture.bridge.subscribers(aid: fixture.switchAID, iid: fixture.onIID)
            let goneID = try #require(subscribed.first)
            #expect(subscribed.count == 1)

            await gone.close()
            await fixture.server.connections.waitUntilRemoved(goneID)
            #expect(await fixture.bridge.subscribers(aid: fixture.switchAID, iid: fixture.onIID).isEmpty)

            // A late subscription for the closed connection is ignored.
            await fixture.bridge.subscribe(connectionID: goneID, aid: fixture.switchAID, iid: fixture.onIID)
            #expect(await fixture.bridge.subscribers(aid: fixture.switchAID, iid: fixture.onIID).isEmpty)

            // Another subscriber still receives events.
            let kept = try await fixture.verifiedController(simulator)
            _ = try await kept.request("PUT", "/characteristics", json: [
                "characteristics": [["aid": fixture.switchAID, "iid": fixture.onIID, "ev": true]],
            ])
            await fixture.bridge.updateCharacteristic(aid: fixture.switchAID, iid: fixture.onIID, value: .bool(true))
            #expect(try await kept.nextEvent().isEvent)
            await kept.close()
        }
    }

    @Test("adding a pairing over /pairings re-advertises as paired", arguments: Transport.allCases)
    func pairingChangeReAdvertises(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            let first = try await fixture.discovery.waitForAdvertisement { _ in true }
            #expect(first.txtRecords["sf"] == "1")
            #expect(first.port == fixture.port)

            let admin = HAPControllerSimulator(pairingID: "Admin")
            _ = try await fixture.pair(as: admin)
            let controller = try await fixture.verifiedController(admin)

            let guest = HAPControllerSimulator(pairingID: "Guest")
            let body = TLV8.encode([
                (type: TLV8Type.state.rawValue, value: Data([1])),
                (type: TLV8Type.method.rawValue, value: Data([3])),
                (type: TLV8Type.identifier.rawValue, value: Data(guest.pairingID.utf8)),
                (type: TLV8Type.publicKey.rawValue, value: guest.identity.publicKeyData),
                (type: TLV8Type.permissions.rawValue, value: Data([0])),
            ])
            let response = try await controller.requestTLV("/pairings", body)
            await controller.close()

            #expect(response.status == 200)
            #expect(await fixture.pairingStore.publicKey(for: "Guest") == guest.identity.publicKeyData)
            // Pair-setup and the add each re-advertise as paired.
            let paired = try await fixture.discovery.waitForAdvertisement(occurrence: 2) { $0.txtRecords["sf"] == "0" }
            #expect(paired.port == fixture.port)
        }
    }

    @Test("adding an accessory re-advertises once per batch with the next c#", arguments: Transport.allCases)
    func accessoryChangeReAdvertises(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            let initial = try await fixture.discovery.waitForAdvertisement { _ in true }
            let configNumber = try #require(initial.txtRecords["c#"].flatMap(Int.init))

            await fixture.service.beginBatchUpdate()
            for serial in ["010", "011"] {
                await fixture.service.addAccessory(
                    info: AccessoryInfo(
                        name: "Extra \(serial)", manufacturer: "Acumen", model: "M",
                        serialNumber: serial, firmwareRevision: "1.0"
                    ),
                    services: [.switch(startIID: 1)]
                )
            }
            await fixture.service.endBatchUpdate()

            let next = String(configNumber + 1)
            let updated = try await fixture.discovery.waitForAdvertisement { $0.txtRecords["c#"] == next }
            #expect(updated.port == fixture.port)
            #expect(!fixture.discovery.advertisedRecords.contains { $0.txtRecords["c#"] == String(configNumber + 2) })
        }
    }

    @Test("stop returns promptly with a controller connected, and closes it", arguments: Transport.allCases)
    func stopWithConnectedController(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            let simulator = HAPControllerSimulator()
            _ = try await fixture.pair(as: simulator)
            let controller = try await fixture.verifiedController(simulator)
            _ = try await controller.request("PUT", "/characteristics", json: [
                "characteristics": [["aid": fixture.switchAID, "iid": fixture.onIID, "ev": true]],
            ])

            let elapsed = await ContinuousClock().measure {
                await fixture.service.stop()
            }
            await controller.waitForClose()
            await controller.close()

            #expect(elapsed < .seconds(5))
            #expect(fixture.discovery.events.last.map { if case .stopped = $0 { true } else { false } } == true)
        }
    }
}

// MARK: - Helpers


extension TestController {
    /// POST a TLV8 body over the encrypted session.
    func requestTLV(_ path: String, _ body: Data) async throws -> TestHTTPMessage {
        try await request("POST", path, tlv: body)
    }
}
