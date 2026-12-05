// ServerFixture.swift
// Copyright 2026 Monagle Pty Ltd

import Foundation
import HAPCore
import HAPCrypto
import HAPTransport
import HAPTestSupport
import HAPLinux
#if canImport(Network)
import HAPApple
#endif

// MARK: - Transport

/// The TCP transports under test. Network.framework only exists on Apple platforms;
/// the SwiftNIO transport runs everywhere.
enum Transport: String, CaseIterable, CustomStringConvertible, Sendable {
    case nio
    #if canImport(Network)
    case network
    #endif

    var description: String { rawValue }
}

// MARK: - ServerFixture

/// A bridge with one switch accessory, served on 127.0.0.1 over one transport
/// and "advertised" to a ``RecordingServiceDiscovery``.
struct ServerFixture: Sendable {
    static let setupCode = "031-45-154"
    static let deviceID = "AA:BB:CC:DD:EE:FF"

    let bridge: HAPBridge
    let identity: HAPIdentity
    let pairingStore: InMemoryPairingStore
    let discovery: RecordingServiceDiscovery
    let server: any HAPConnectionServer
    let service: HAPBridgeService
    let switchAID: UInt64
    let onIID: UInt64

    var port: UInt16 { service.port }

    /// Start a fixture on `transport`, run `body`, and stop the service whether
    /// `body` returns or throws.
    static func with<T: Sendable>(
        _ transport: Transport,
        identity: HAPIdentity = HAPIdentity(),
        pairingStore: InMemoryPairingStore = InMemoryPairingStore(),
        discovery: RecordingServiceDiscovery = RecordingServiceDiscovery(),
        _ body: (ServerFixture) async throws -> T
    ) async throws -> T {
        let fixture = await make(transport, identity: identity, pairingStore: pairingStore, discovery: discovery)
        do {
            try await fixture.service.start(port: 0)
            let result = try await body(fixture)
            await fixture.service.stop()
            return result
        } catch {
            await fixture.service.stop()
            throw error
        }
    }

    /// A server for `bridge` on 127.0.0.1 over `transport`.
    static func makeServer(
        _ transport: Transport,
        bridge: HAPBridge,
        identity: HAPIdentity,
        pairingStore: InMemoryPairingStore
    ) -> any HAPConnectionServer {
        switch transport {
        case .nio:
            LinuxTCPServer(
                bridge: bridge, setupCode: setupCode, identity: identity,
                pairingStore: pairingStore, deviceID: deviceID, host: "127.0.0.1"
            )
        #if canImport(Network)
        case .network:
            AppleTCPServer(
                bridge: bridge, setupCode: setupCode, identity: identity,
                pairingStore: pairingStore, deviceID: deviceID, host: "127.0.0.1"
            )
        #endif
        }
    }

    private static func make(
        _ transport: Transport,
        identity: HAPIdentity,
        pairingStore: InMemoryPairingStore,
        discovery: RecordingServiceDiscovery
    ) async -> ServerFixture {
        let bridge = HAPBridge(info: AccessoryInfo(
            name: "Test Bridge",
            manufacturer: "Acumen",
            model: "Bridge1",
            serialNumber: "001",
            firmwareRevision: "1.0.0"
        ))
        let aid = await bridge.addAccessory(
            info: AccessoryInfo(
                name: "Test Switch",
                manufacturer: "Acumen",
                model: "Switch1",
                serialNumber: "002",
                firmwareRevision: "1.0.0"
            ),
            services: [.switch(startIID: 1)]
        )
        let onIID = await bridge.accessoryDatabase()
            .first { $0.aid == aid }!
            .services.flatMap(\.characteristics)
            .first { $0.type == .on }!
            .iid

        let server = makeServer(transport, bridge: bridge, identity: identity, pairingStore: pairingStore)
        let service = HAPBridgeService(
            bridge: bridge,
            server: server,
            discovery: discovery,
            deviceID: deviceID,
            retryDelay: { _ in .milliseconds(1) },
            logger: .init(label: "hap.test")
        )
        return ServerFixture(
            bridge: bridge,
            identity: identity,
            pairingStore: pairingStore,
            discovery: discovery,
            server: server,
            service: service,
            switchAID: aid,
            onIID: onIID
        )
    }

    /// Connect a new controller (fresh pairing identity unless given one).
    func connect(as simulator: HAPControllerSimulator = HAPControllerSimulator()) async throws -> TestController {
        try await TestController.connect(port: port, as: simulator)
    }

    /// Connect, pair-setup, and close; returns the paired simulator and the accessory LTPK.
    func pair(as simulator: HAPControllerSimulator = HAPControllerSimulator()) async throws -> Data {
        let controller = try await connect(as: simulator)
        do {
            let accessoryLTPK = try await controller.pairSetup(setupCode: Self.setupCode)
            await controller.close()
            return accessoryLTPK
        } catch {
            await controller.close()
            throw error
        }
    }

    /// Connect and pair-verify as an already-paired `simulator`.
    func verifiedController(_ simulator: HAPControllerSimulator) async throws -> TestController {
        let controller = try await connect(as: simulator)
        do {
            try await controller.pairVerify(accessoryLTPK: identity.publicKeyData)
            return controller
        } catch {
            await controller.close()
            throw error
        }
    }
}
