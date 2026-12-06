// HAPConnectionRegistry.swift
// Copyright 2026 Monagle Pty Ltd

import Foundation
import Logging
import Synchronization
import HAPCore

// MARK: - HAPConnectionRegistry

/// The open connections of one accessory server, independent of the socket API.
///
/// A transport calls ``open(send:close:)`` when a controller connects and
/// ``remove(_:)`` when the socket closes. The registry assigns connection IDs,
/// shares the pair-setup gate, routes event notifications to subscribed
/// connections, closes a removed controller's connections, and closes every
/// connection when the server stops.
public final class HAPConnectionRegistry: Sendable {
    public let configuration: HAPConnectionConfiguration

    /// One pair-setup at a time and a limit on failed attempts, across every connection.
    public let pairSetupGate = PairSetupGate()

    private let logger: Logger
    private let state = Mutex(State())

    private struct State {
        var nextID = 0
        var connections: [Int: HAPConnection] = [:]
        var onPairingChange: (@Sendable () async -> Void)?
        /// Set by ``closeAll()``: a connection accepted afterwards is closed at once.
        var closed = false
        /// Connections whose cleanup has finished.
        var removed: Set<Int> = []
        /// Connections forgotten whose cleanup hasn't finished yet.
        var cleaning = 0

        /// Open connections, counting those still being cleaned up.
        var openCount: Int { connections.count + cleaning }
        var waiters: [UUID: Waiter] = [:]
    }

    private struct Waiter {
        let isSatisfied: @Sendable (_ removed: Set<Int>, _ openCount: Int) -> Bool
        let continuation: CheckedContinuation<Void, Never>
    }

    public init(configuration: HAPConnectionConfiguration, logger: Logger) {
        self.configuration = configuration
        self.logger = logger
    }

    // MARK: - Pairing changes

    /// Called after any connection adds or removes a pairing. Read when the
    /// change happens, so it may be set after connections are open.
    public var onPairingChange: (@Sendable () async -> Void)? {
        get { state.withLock { $0.onPairingChange } }
        set { state.withLock { $0.onPairingChange = newValue } }
    }

    // MARK: - Connections

    /// The number of open connections.
    public var count: Int {
        state.withLock { $0.connections.count }
    }

    /// Accept connections again after ``closeAll()``. Servers call this when they start.
    public func reopen() {
        state.withLock { $0.closed = false }
    }

    /// Register a newly accepted connection. After ``closeAll()`` (the server is
    /// stopping) the connection is closed at once.
    ///
    /// - Parameters:
    ///   - send: Queues bytes on the connection's socket without blocking or suspending.
    ///   - close: Closes the socket without blocking or suspending. The transport
    ///     then calls ``remove(_:)``.
    public func open(
        send: @escaping @Sendable (Data) -> Void,
        close: @escaping @Sendable () -> Void
    ) -> HAPConnection {
        let pairingChange: @Sendable () async -> Void = { [weak self] in
            await self?.onPairingChange?()
        }
        let disconnect: @Sendable (HAPDisconnect) async -> Void = { [weak self] scope in
            self?.disconnect(scope)
        }
        let (connection, closed) = state.withLock { state in
            let id = state.nextID
            state.nextID += 1
            let connection = HAPConnection(
                id: id,
                configuration: configuration,
                pairSetupGate: pairSetupGate,
                onPairingChange: pairingChange,
                logger: logger,
                send: send,
                close: close,
                disconnect: disconnect
            )
            if !state.closed {
                state.connections[id] = connection
            }
            return (connection, state.closed)
        }
        if closed {
            logger.debug("Connection \(connection.id) accepted while stopping — closed")
            connection.shutDown()
        }
        return connection
    }

    /// A connection's socket has closed: forget it, drop its event subscriptions
    /// (a subscription still in flight for it is ignored), and release its pair-setup.
    public func remove(_ connectionID: Int) async {
        let connection = state.withLock { state in
            let connection = state.connections.removeValue(forKey: connectionID)
            if connection != nil { state.cleaning += 1 }
            return connection
        }
        if let connection {
            await cleanUp(connection)
        } else {
            // Already cleaned up by closeAll(); make sure a late subscription is ignored.
            await configuration.bridge.unsubscribeAll(connectionID: connectionID)
            finishRemoval(connectionID, wasCleaning: false)
        }
    }

    /// Close the connections `scope` names. Each is then removed when its socket closes.
    public func disconnect(_ scope: HAPDisconnect) {
        let targets: [HAPConnection] = state.withLock { state in
            switch scope {
            case .none:
                return []
            case .all:
                return Array(state.connections.values)
            case .controllers(let controllerIDs):
                return state.connections.values.filter {
                    $0.controllerID.map(controllerIDs.contains) ?? false
                }
            }
        }
        for connection in targets {
            logger.info("Connection \(connection.id): closing — its pairing was removed")
            connection.shutDown()
        }
    }

    /// Close every open connection, forget them all, and close any accepted later
    /// until ``reopen()``.
    public func closeAll() async {
        let connections = state.withLock { state in
            state.closed = true
            let connections = Array(state.connections.values)
            state.connections.removeAll()
            state.cleaning += connections.count
            return connections
        }
        for connection in connections {
            connection.shutDown()
            await cleanUp(connection)
        }
    }

    // MARK: - Events

    /// Send a pre-built EVENT/1.0 payload to each listed connection, encrypted
    /// with that connection's session keys.
    public func sendEvent(_ eventData: Data, to connectionIDs: Set<Int>) {
        let connections = state.withLock { state in
            connectionIDs.compactMap { state.connections[$0] }
        }
        for connection in connections {
            connection.sendEvent(eventData)
        }
    }

    // MARK: - Testing

    /// Wait until the cleanup of `connectionID` has finished, or the task is cancelled.
    package func waitUntilRemoved(_ connectionID: Int) async {
        await waitUntil { removed, _ in removed.contains(connectionID) }
    }

    /// Wait until no more than `count` connections are open and every closed one
    /// is cleaned up, or the task is cancelled.
    package func waitUntilOpenConnections(atMost count: Int) async {
        await waitUntil { _, open in open <= count }
    }

    private func waitUntil(_ isSatisfied: @escaping @Sendable (Set<Int>, Int) -> Bool) async {
        let id = UUID()
        await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                let done = state.withLock { state in
                    if isSatisfied(state.removed, state.openCount) || Task.isCancelled { return true }
                    state.waiters[id] = Waiter(isSatisfied: isSatisfied, continuation: continuation)
                    return false
                }
                if done { continuation.resume() }
            }
        } onCancel: {
            let waiter = state.withLock { $0.waiters.removeValue(forKey: id) }
            waiter?.continuation.resume()
        }
    }

    // MARK: - Private

    private func cleanUp(_ connection: HAPConnection) async {
        await connection.connectionDidClose()
        await configuration.bridge.unsubscribeAll(connectionID: connection.id)
        finishRemoval(connection.id, wasCleaning: true)
    }

    private func finishRemoval(_ connectionID: Int, wasCleaning: Bool) {
        let due = state.withLock { state in
            state.removed.insert(connectionID)
            if wasCleaning { state.cleaning -= 1 }
            let due = state.waiters.filter { $0.value.isSatisfied(state.removed, state.openCount) }
            for key in due.keys { state.waiters.removeValue(forKey: key) }
            return due.values.map(\.continuation)
        }
        for continuation in due { continuation.resume() }
    }
}
