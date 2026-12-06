// LinuxHAPService.swift
// Copyright 2026 Monagle Pty Ltd

import Foundation
import Logging
import MDNSCore
import MDNSLinux
import HAPCore
import HAPCrypto
import HAPTransport

// MARK: - LinuxHAPService

/// High-level HAP service for Linux. Combines SwiftNIO TCP server, mDNS advertisement, and bridge management.
///
/// Same API as `AppleHAPService`; both delegate to ``HAPBridgeService``.
public actor LinuxHAPService {
    private let service: HAPBridgeService
    private let server: LinuxTCPServer

    /// - Parameters:
    ///   - discovery: Advertises the bridge. Defaults to `LinuxServiceDiscovery`.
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
        logger: Logger = Logger(label: "hap.linux")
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
    ///   - discovery: Advertises the bridge. Defaults to `LinuxServiceDiscovery`.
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
        logger: Logger = Logger(label: "hap.linux")
    ) {
        let server = LinuxTCPServer(
            bridge: bridge,
            setupCode: setupCode,
            identity: identity ?? HAPIdentity(),
            pairingStore: pairingStore ?? InMemoryPairingStore(),
            deviceID: deviceID,
            host: host ?? "::",
            logger: logger
        )
        self.server = server
        self.service = HAPBridgeService(
            bridge: bridge,
            server: server,
            discovery: discovery ?? LinuxServiceDiscovery(logger: logger),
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
