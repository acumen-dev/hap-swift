// HAPServerProtocolTests.swift
// Copyright 2026 Monagle Pty Ltd

import Foundation
import Testing
import HAPCore
import HAPCrypto
import HAPTransport
import HAPTestSupport

// MARK: - HAPServerProtocolTests

/// Writes, framing, start-up and event ordering over TCP, on every transport.
@Suite("HAP server protocol", .timeLimit(.minutes(1)))
struct HAPServerProtocolTests {

    // MARK: - Writes

    @Test("written values take the characteristic's format; an impossible one gets -70410", arguments: Transport.allCases)
    func valueCoercion(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            let thermostatAID = await fixture.bridge.addAccessory(
                info: AccessoryInfo(name: "Thermostat", manufacturer: "Acumen", model: "T", serialNumber: "T1", firmwareRevision: "1.0"),
                services: [.thermostat(startIID: 1)]
            )
            let garageAID = await fixture.bridge.addAccessory(
                info: AccessoryInfo(name: "Garage", manufacturer: "Acumen", model: "G", serialNumber: "G1", firmwareRevision: "1.0"),
                services: [.garageDoorOpener(startIID: 1)]
            )
            let targetTemperatureIID = try await fixture.iid(of: .targetTemperature, aid: thermostatAID)
            let targetDoorIID = try await fixture.iid(of: .targetDoorState, aid: garageAID)

            let written = WrittenValues()
            for (aid, iid) in [(fixture.switchAID, fixture.onIID), (thermostatAID, targetTemperatureIID), (garageAID, targetDoorIID)] {
                await fixture.bridge.registerWriteHandler(aid: aid, iid: iid) { value in
                    await written.append(value)
                }
            }
            let simulator = HAPControllerSimulator()
            _ = try await fixture.pair(as: simulator)
            let controller = try await fixture.verifiedController(simulator)

            // A bool characteristic written as 1, a float one as 22.
            let accepted = try await controller.request("PUT", "/characteristics", json: [
                "characteristics": [
                    ["aid": fixture.switchAID, "iid": fixture.onIID, "value": 1],
                    ["aid": thermostatAID, "iid": targetTemperatureIID, "value": 22],
                ],
            ])
            // A uint8 written as 300: rejected for that characteristic alone.
            let mixed = try await controller.request("PUT", "/characteristics", json: [
                "characteristics": [
                    ["aid": garageAID, "iid": targetDoorIID, "value": 300],
                    ["aid": fixture.switchAID, "iid": fixture.onIID, "value": false],
                ],
            ])
            await controller.close()

            #expect(accepted.status == 204)
            #expect(mixed.status == 207)
            let statuses = try #require(mixed.json?["characteristics"] as? [[String: Any]])
            let byIID = Dictionary(uniqueKeysWithValues: statuses.map {
                (($0["iid"] as? NSNumber)?.uint64Value ?? 0, ($0["status"] as? NSNumber)?.intValue ?? 1)
            })
            #expect(byIID[targetDoorIID] == HAPStatus.invalidValueInRequest.rawValue)
            #expect(byIID[fixture.onIID] == 0)
            #expect(await written.values == [.bool(true), .float(22), .bool(false)])
            #expect(await fixture.bridge.readCharacteristic(aid: garageAID, iid: targetDoorIID) == .uint8(1))
        }
    }

    // MARK: - Framing

    @Test("a request split across frames, and two requests in one write, are both answered", arguments: Transport.allCases)
    func inboundFraming(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            let simulator = HAPControllerSimulator()
            _ = try await fixture.pair(as: simulator)
            let controller = try await fixture.verifiedController(simulator)

            let body = try JSONSerialization.data(withJSONObject: [
                "characteristics": [["aid": fixture.switchAID, "iid": fixture.onIID, "value": true]],
            ])
            var put = Data("PUT /characteristics HTTP/1.1\r\nContent-Type: application/hap+json\r\nContent-Length: \(body.count)\r\n\r\n".utf8)
            put.append(body)
            // Split inside the headers and again inside the body.
            try await controller.sendEncryptedFrames(put, splits: [10, put.count - 5])
            let first = try await controller.nextMessage()

            let get = Data("GET /accessories HTTP/1.1\r\n\r\n".utf8)
            try await controller.sendEncryptedFrames(get + get, splits: [get.count])
            let second = try await controller.nextMessage()
            let third = try await controller.nextMessage()
            await controller.close()

            #expect(first.status == 204)
            #expect(await fixture.bridge.readCharacteristic(aid: fixture.switchAID, iid: fixture.onIID) == .bool(true))
            #expect(second.status == 200 && third.status == 200)
        }
    }

    @Test("a frame that fails to decrypt closes the connection", arguments: Transport.allCases)
    func decryptFailureCloses(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            let simulator = HAPControllerSimulator()
            _ = try await fixture.pair(as: simulator)
            let controller = try await fixture.verifiedController(simulator)
            // A well-formed header for 4 bytes, with garbage for ciphertext and tag.
            try await controller.sendRaw(Data([4, 0]) + Data(repeating: 0xAB, count: 20))
            await controller.waitForClose()
            await controller.close()
        }
    }

    @Test("an oversized unencrypted request closes the connection", arguments: Transport.allCases)
    func plaintextBufferCap(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            let controller = try await fixture.connect()
            try await controller.sendRaw(Data(repeating: 0x41, count: HAPConnection.maximumPlaintextBuffer + 1))
            await controller.waitForClose()
            await controller.close()
        }
    }

    @Test("responses over 1024 bytes are split into 1024-byte frames", arguments: Transport.allCases)
    func outboundFraming(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            for index in 0 ..< 10 {
                await fixture.bridge.addAccessory(
                    info: AccessoryInfo(name: "Light \(index)", manufacturer: "Acumen", model: "L", serialNumber: "L\(index)", firmwareRevision: "1.0"),
                    services: [.lightbulb(startIID: 1, supportsColorTemperature: true)]
                )
            }
            let simulator = HAPControllerSimulator()
            _ = try await fixture.pair(as: simulator)
            let controller = try await fixture.verifiedController(simulator)
            let response = try await controller.request("GET", "/accessories")
            await controller.close()

            #expect(response.status == 200)
            #expect(response.body.count > 4 * 1024)
            #expect(controller.largestFrame == 1024)
            #expect(controller.framesReceived > 4)
        }
    }

    // MARK: - Events

    @Test("a response and a stream of events on one connection all arrive whole and in order", arguments: Transport.allCases)
    func responseAndEventRace(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            let simulator = HAPControllerSimulator()
            _ = try await fixture.pair(as: simulator)
            let controller = try await fixture.verifiedController(simulator)
            _ = try await controller.request("PUT", "/characteristics", json: [
                "characteristics": [["aid": fixture.switchAID, "iid": fixture.onIID, "ev": true]],
            ])

            let updates = 50
            let bridge = fixture.bridge
            let (aid, iid) = (fixture.switchAID, fixture.onIID)
            let updater = Task {
                for index in 0 ..< updates {
                    await bridge.updateCharacteristic(aid: aid, iid: iid, value: .bool(index % 2 == 0))
                }
            }
            var responses: [Int] = []
            for _ in 0 ..< 10 {
                responses.append(try await controller.request("GET", "/accessories").status)
            }
            await updater.value

            var values: [Bool] = []
            while values.count < updates {
                let event = try await controller.nextEvent()
                let characteristic = (event.json?["characteristics"] as? [[String: Any]])?.first
                values.append((characteristic?["value"] as? NSNumber)?.boolValue ?? false)
            }
            await controller.close()

            #expect(responses == Array(repeating: 200, count: 10))
            #expect(values == (0 ..< updates).map { $0 % 2 == 0 })
        }
    }

    // MARK: - Start-up

    @Test("an advertisement that fails is retried while the server keeps serving", arguments: Transport.allCases)
    func advertiseRetry(_ transport: Transport) async throws {
        let discovery = RecordingServiceDiscovery(failingFirst: 2)
        try await ServerFixture.with(transport, discovery: discovery) { fixture in
            #expect(fixture.port != 0)
            let advertised = try await discovery.waitForAdvertisement { _ in true }
            #expect(advertised.port == fixture.port)
            // The server was up the whole time.
            _ = try await fixture.pair()
        }
    }

    @Test("a port already in use is a bind failure", arguments: Transport.allCases)
    func bindFailure(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            let bridge = HAPBridge(info: AccessoryInfo(name: "B", manufacturer: "A", model: "M", serialNumber: "1", firmwareRevision: "1"))
            let server = ServerFixture.makeServer(transport, bridge: bridge, identity: HAPIdentity(), pairingStore: InMemoryPairingStore())
            let discovery = RecordingServiceDiscovery()
            let service = HAPBridgeService(bridge: bridge, server: server, discovery: discovery, deviceID: "11:22:33:44:55:66", logger: .init(label: "hap.test"))
            await #expect {
                try await service.start(port: fixture.port)
            } throws: { error in
                if case HAPServiceError.bindFailed = error { return true }
                return false
            }
            await service.stop()
            #expect(discovery.advertisedRecords.isEmpty)
        }
    }

    @Test("starting a started server replaces its listener, freeing the port", arguments: Transport.allCases)
    func restartReplacesListener(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            let port = fixture.port
            // Only possible once the old listener has let the port go.
            try await fixture.server.start(port: port)
            #expect(fixture.port == port)
            _ = try await fixture.pair()
        }
    }

    @Test("nothing is advertised after stop", arguments: Transport.allCases)
    func noAdvertisingAfterStop(_ transport: Transport) async throws {
        try await ServerFixture.with(transport) { fixture in
            await fixture.service.stop()
            await fixture.bridge.addAccessory(
                info: AccessoryInfo(name: "Late", manufacturer: "A", model: "M", serialNumber: "9", firmwareRevision: "1"),
                services: [.switch(startIID: 1)]
            )
            try await fixture.service.reAdvertise()
            guard case .stopped = fixture.discovery.events.last else {
                Issue.record("advertised after stop: \(fixture.discovery.events)")
                return
            }
        }
    }
}

// MARK: - Helpers

actor WrittenValues {
    var values: [HAPCharacteristicValue] = []
    func append(_ value: HAPCharacteristicValue) { values.append(value) }
}

extension ServerFixture {
    func iid(of type: HAPCharacteristicType, aid: UInt64) async throws -> UInt64 {
        try #require(await bridge.accessoryDatabase()
            .first { $0.aid == aid }?
            .services.flatMap(\.characteristics)
            .first { $0.type == type }?
            .iid)
    }
}
