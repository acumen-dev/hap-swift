// HAPBridgeService.swift
// Copyright 2026 Monagle Pty Ltd

import Foundation
import Logging
import MDNSCore
import HAPCore
import HAPCrypto

// MARK: - HAPServiceError

public enum HAPServiceError: Error, Sendable {
    /// The server could not listen on the requested port. Advertising failures
    /// are not errors: the service keeps retrying them.
    case bindFailed(port: UInt16, underlying: any Error)
}

// MARK: - HAPBridgeService

/// A HAP bridge served over any ``HAPConnectionServer`` and advertised through
/// any `ServiceDiscovery`.
///
/// This is the platform-independent half of `AppleHAPService` and
/// `LinuxHAPService`: it re-advertises when pairings or the configuration number
/// change, and fans characteristic changes out to subscribed connections.
///
/// Advertising never fails ``start(port:)``: a failed advertisement is retried
/// with backoff until it succeeds, a newer advertisement replaces it, or the
/// service stops. Nothing is advertised after ``stop()``.
public actor HAPBridgeService {
    private let bridge: HAPBridge
    private let server: any HAPConnectionServer
    private let advertiser: HAPAdvertiser
    private let pairingStore: any PairingStore
    private let deviceID: String
    private let setupID: String
    private let logger: Logger
    private let retryDelay: @Sendable (_ attempt: Int) -> Duration
    private var handlersInstalled = false
    private var running = false
    private var advertising: Task<Void, Never>?

    /// The default backoff between advertising attempts: 1 s, doubling to at most 60 s.
    public static let defaultRetryDelay: @Sendable (Int) -> Duration = { attempt in
        .seconds(min(60, 1 << min(attempt, 6)))
    }

    /// - Parameter retryDelay: How long to wait before advertising attempt
    ///   `attempt + 1` after `attempt` failed (the first retry is attempt 0).
    public init(
        bridge: HAPBridge,
        server: any HAPConnectionServer,
        discovery: any ServiceDiscovery,
        deviceID: String,
        setupID: String = "ACMN",
        retryDelay: @escaping @Sendable (_ attempt: Int) -> Duration = HAPBridgeService.defaultRetryDelay,
        logger: Logger
    ) {
        self.bridge = bridge
        self.server = server
        self.advertiser = HAPAdvertiser(discovery: discovery, deviceID: deviceID)
        self.pairingStore = server.connections.configuration.pairingStore
        self.deviceID = deviceID
        self.setupID = setupID
        self.retryDelay = retryDelay
        self.logger = logger
    }

    // MARK: - Port

    /// The TCP port the server is listening on. Zero until ``start(port:)`` completes.
    public nonisolated var port: UInt16 { server.listeningPort }

    // MARK: - Lifecycle

    /// Listen on `port` (zero: any) and advertise.
    ///
    /// - Throws: ``HAPServiceError/bindFailed(port:underlying:)`` when the server
    ///   can't listen. An advertising failure doesn't throw; it is retried.
    public func start(port: UInt16 = 0) async throws {
        await installHandlers()

        do {
            try await server.start(port: port)
        } catch {
            throw HAPServiceError.bindFailed(port: port, underlying: error)
        }
        running = true
        let actualPort = server.listeningPort
        logger.info("HAP service started on port \(actualPort), device ID: \(deviceID)")

        _ = await advertise(stoppingFirst: false).value
    }

    public func stop() async {
        running = false
        // Let an attempt already talking to the discovery finish before the
        // goodbye, so nothing is advertised after it.
        let inFlight = advertising
        advertising = nil
        inFlight?.cancel()
        await inFlight?.value
        await advertiser.stopAdvertising()
        await server.stop()
        logger.info("HAP service stopped")
    }

    // MARK: - Accessory Management

    @discardableResult
    public func addAccessory(info: AccessoryInfo, services: [HAPService], aid: UInt64? = nil) async -> UInt64 {
        await bridge.addAccessory(info: info, services: services, aid: aid)
    }

    public func removeAccessory(aid: UInt64) async {
        await bridge.removeAccessory(aid: aid)
    }

    // MARK: - Connections

    /// Close every open connection, e.g. after removing every pairing. The
    /// server keeps listening.
    public func disconnectAll() {
        server.connections.disconnect(.all)
    }

    // MARK: - Re-advertisement

    /// Re-advertise the service with current state.
    ///
    /// Call after externally modifying the pairing store (e.g., clearing all
    /// pairings via an admin flow) so the mDNS TXT record reflects the new
    /// pairing status (`sf` flag) without restarting. If the first attempt fails
    /// it is retried in the background and the error is thrown.
    public func reAdvertise() async throws {
        guard running else { return }
        if let error = await advertise(stoppingFirst: true).value {
            throw error
        }
    }

    // MARK: - Batch Updates

    /// Begin a batch update — suppresses re-advertisement until ``endBatchUpdate()`` is called.
    public func beginBatchUpdate() async {
        await bridge.beginBatchUpdate()
    }

    /// End a batch update — re-advertises once with updated configuration number.
    public func endBatchUpdate() async {
        await bridge.endBatchUpdate()
    }

    // MARK: - Private

    /// Replace any advertising in progress with a new attempt, retried until it
    /// succeeds or the service stops. The returned task's value is the first
    /// attempt's error, or `nil` if it succeeded; retries carry on after it.
    @discardableResult
    private func advertise(stoppingFirst: Bool, configNumber: Int? = nil) -> Task<(any Error)?, Never> {
        let previous = advertising
        previous?.cancel()
        let firstAttempt = AsyncStream.makeStream(of: (any Error)?.self)
        let attempt: @Sendable () async throws -> Void = { [advertiser, bridge, pairingStore, setupID, server] in
            if stoppingFirst { await advertiser.stopAdvertising() }
            let isPaired = await pairingStore.isPaired
            let cn: Int
            if let configNumber { cn = configNumber } else { cn = await bridge.currentConfigurationNumber }
            try await advertiser.advertise(
                name: await bridge.accessoryDatabase().first?.name ?? "HAP Bridge",
                port: server.listeningPort,
                category: bridge.category,
                setupID: setupID,
                configNumber: cn,
                isPaired: isPaired
            )
        }
        let retryDelay = self.retryDelay
        let logger = self.logger
        advertising = Task {
            // An attempt already talking to the discovery finishes first, so a stale
            // `sf` or `c#` can't land after this one.
            await previous?.value
            var failures = 0
            while !Task.isCancelled {
                do {
                    try await attempt()
                    if failures == 0 { firstAttempt.continuation.yield(nil) }
                    if failures > 0 { logger.info("HAP advertisement succeeded after \(failures) failed attempt(s)") }
                    break
                } catch {
                    if failures == 0 { firstAttempt.continuation.yield(error) }
                    let delay = retryDelay(failures)
                    logger.warning("HAP advertisement failed (\(error)); retrying in \(delay)")
                    failures += 1
                    do { try await Task.sleep(for: delay) } catch { break }
                }
            }
            firstAttempt.continuation.finish()
        }
        return Task {
            for await result in firstAttempt.stream { return result }
            return nil
        }
    }

    /// Advertise again unless the service has stopped.
    private func readvertise(stoppingFirst: Bool, configNumber: Int? = nil) {
        guard running else { return }
        advertise(stoppingFirst: stoppingFirst, configNumber: configNumber)
    }

    /// Wire the bridge and the server to the advertiser, once per service — a
    /// second ``start(port:)`` (a retry on another port) must not register the
    /// bridge's handlers twice.
    private func installHandlers() async {
        guard !handlersInstalled else { return }
        handlersInstalled = true

        // A controller added or removed a pairing: update the `sf` flag.
        server.connections.onPairingChange = { [weak self] in
            await self?.readvertise(stoppingFirst: false)
        }

        // Accessories were added or removed: stop and re-advertise with the new c#.
        // A full stop+re-advertise cycle is required (not just a TXT record update)
        // for iOS to re-read /accessories and discover newly added bridged accessories.
        await bridge.addAccessoryChangeHandler { [weak self] configNumber in
            await self?.readvertise(stoppingFirst: true, configNumber: configNumber)
        }

        // A subscribed characteristic changed: send each subscriber an encrypted EVENT/1.0.
        let connections = server.connections
        await bridge.setCharacteristicChangeHandler { subscribers, eventData in
            connections.sendEvent(eventData, to: subscribers)
        }
    }
}
