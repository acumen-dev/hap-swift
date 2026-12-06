// AppleHAPService.swift
// Copyright 2026 Monagle Pty Ltd

#if canImport(Network)
import Foundation
import Logging
import MDNSCore
import MDNSApple
import HAPCore
import HAPCrypto
import HAPTransport

// MARK: - AppleHAPService

/// High-level HAP service for Apple platforms. Combines TCP server, mDNS advertisement, and bridge management.
///
/// Same API as `LinuxHAPService`; both delegate to ``HAPBridgeService``.
public actor AppleHAPService {
    private let service: HAPBridgeService
    private let server: AppleTCPServer

    /// - Parameters:
    ///   - discovery: Advertises the bridge. Defaults to Bonjour (`AppleServiceDiscovery`).
    ///   - host: The local address to listen on; `nil` for every interface.
    public init(
        info: AccessoryInfo,
        setupCode: String,
        deviceID: String,
        setupID: String = "ACMN",
        identity: HAPIdentity? = nil,
        pairingStore: (any PairingStore)? = nil,
        discovery: (any ServiceDiscovery)? = nil,
        host: String? = nil,
        logger: Logger = Logger(label: "hap.apple")
    ) {
        self.init(
            bridge: HAPBridge(info: info),
            setupCode: setupCode,
            deviceID: deviceID,
            setupID: setupID,
            identity: identity,
            pairingStore: pairingStore,
            discovery: discovery,
            host: host,
            logger: logger
        )
    }

    /// Create a HAP service using an existing bridge that already has accessories provisioned.
    ///
    /// - Parameters:
    ///   - discovery: Advertises the bridge. Defaults to Bonjour (`AppleServiceDiscovery`).
    ///   - host: The local address to listen on; `nil` for every interface.
    public init(
        bridge: HAPBridge,
        setupCode: String,
        deviceID: String,
        setupID: String = "ACMN",
        identity: HAPIdentity? = nil,
        pairingStore: (any PairingStore)? = nil,
        discovery: (any ServiceDiscovery)? = nil,
        host: String? = nil,
        logger: Logger = Logger(label: "hap.apple")
    ) {
        let server = AppleTCPServer(
            bridge: bridge,
            setupCode: setupCode,
            identity: identity ?? HAPIdentity(),
            pairingStore: pairingStore ?? InMemoryPairingStore(),
            deviceID: deviceID,
            host: host,
            logger: logger
        )
        self.server = server
        self.service = HAPBridgeService(
            bridge: bridge,
            server: server,
            discovery: discovery ?? AppleServiceDiscovery(logger: logger),
            deviceID: deviceID,
            setupID: setupID,
            logger: logger
        )
    }

    // MARK: - Port

    /// The TCP port the server is listening on. Zero until ``start(port:)`` completes.
    public nonisolated var port: UInt16 { server.listeningPort }

    // MARK: - Lifecycle

    /// - Throws: ``HAPServiceError/bindFailed(port:underlying:)`` when the server
    ///   can't listen. Advertising failures are retried, not thrown.
    public func start(port: UInt16 = 0) async throws {
        try await service.start(port: port)
    }

    public func stop() async {
        await service.stop()
    }

    // MARK: - Accessory Management

    @discardableResult
    public func addAccessory(info: AccessoryInfo, services: [HAPService], aid: UInt64? = nil) async -> UInt64 {
        await service.addAccessory(info: info, services: services, aid: aid)
    }

    public func removeAccessory(aid: UInt64) async {
        await service.removeAccessory(aid: aid)
    }

    // MARK: - Connections

    /// Close every open connection, e.g. after removing every pairing. The
    /// server keeps listening.
    public func disconnectAll() async {
        await service.disconnectAll()
    }

    // MARK: - Re-advertisement

    /// Re-advertise the service with current state.
    ///
    /// Call after externally modifying the pairing store (e.g., clearing all
    /// pairings via an admin flow) so the mDNS TXT record reflects the new
    /// pairing status (`sf` flag) without restarting.
    public func reAdvertise() async throws {
        try await service.reAdvertise()
    }

    // MARK: - Batch Updates

    /// Begin a batch update — suppresses re-advertisement until ``endBatchUpdate()`` is called.
    public func beginBatchUpdate() async {
        await service.beginBatchUpdate()
    }

    /// End a batch update — re-advertises once with updated configuration number.
    public func endBatchUpdate() async {
        await service.endBatchUpdate()
    }
}
#endif
