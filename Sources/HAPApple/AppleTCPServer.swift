// AppleTCPServer.swift
// Copyright 2026 Monagle Pty Ltd

#if canImport(Network)
import Foundation
import Network
import Logging
import Synchronization
import HAPCore
import HAPCrypto
import HAPTransport

// MARK: - AppleTCPServer

/// HAP TCP server on Network.framework. Each accepted connection is handled by a
/// ``HAPConnection`` from ``connections``.
public final class AppleTCPServer: HAPServer, HAPConnectionServer, Sendable {
    public let connections: HAPConnectionRegistry
    private let host: String?
    private let logger: Logger
    private let state = Mutex(State())

    private struct State {
        var listener: NWListener?
        var port: UInt16 = 0
    }

    /// - Parameters:
    ///   - host: The local address to listen on, or `nil` for every interface.
    public init(
        bridge: HAPBridge,
        setupCode: String,
        identity: HAPIdentity,
        pairingStore: any PairingStore,
        deviceID: String,
        host: String? = nil,
        logger: Logger = Logger(label: "hap.apple.tcp")
    ) {
        self.connections = HAPConnectionRegistry(
            configuration: HAPConnectionConfiguration(
                bridge: bridge,
                setupCode: setupCode,
                identity: identity,
                pairingStore: pairingStore,
                deviceID: deviceID
            ),
            logger: logger
        )
        self.host = host
        self.logger = logger
    }

    // MARK: - HAPServer

    public var port: UInt16 { listeningPort }

    public var listeningPort: UInt16 {
        state.withLock { $0.port }
    }

    /// Listen on `port`. A server already listening closes its old listener first
    /// (open connections stay open).
    public func start(port: UInt16) async throws {
        let previous = state.withLock { state in
            defer { state.listener = nil; state.port = 0 }
            return state.listener
        }
        if let previous {
            logger.debug("HAP server restarting: closing the previous listener")
            await Self.cancelAndWait(previous)
        }
        connections.reopen()

        let params = NWParameters.tcp
        let listenPort: NWEndpoint.Port = port == 0 ? .any : NWEndpoint.Port(rawValue: port)!
        let listener: NWListener
        if let host {
            params.requiredLocalEndpoint = .hostPort(host: NWEndpoint.Host(host), port: listenPort)
            listener = try NWListener(using: params)
        } else if port == 0 {
            listener = try NWListener(using: params)
        } else {
            listener = try NWListener(using: params, on: listenPort)
        }

        listener.newConnectionHandler = { [weak self] connection in
            self?.handleNewConnection(connection)
        }

        // Multiple states (.ready then .cancelled) can fire over the listener's
        // lifetime — only the first may resume the continuation.
        let resumed = Mutex(false)
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let resume: @Sendable (Result<Void, Error>) -> Void = { result in
                let first = resumed.withLock { done in
                    defer { done = true }
                    return !done
                }
                if first { continuation.resume(with: result) }
            }

            listener.stateUpdateHandler = { [weak self] state in
                guard let self else { return }
                switch state {
                case .ready:
                    if let actualPort = listener.port?.rawValue {
                        self.state.withLock { $0.port = actualPort }
                        self.logger.info("HAP server listening on port \(actualPort)")
                    }
                    resume(.success(()))
                case .failed(let error):
                    self.logger.error("HAP listener failed: \(error)")
                    listener.cancel()
                    resume(.failure(error))
                case .cancelled:
                    self.logger.debug("HAP listener cancelled")
                    resume(.failure(HAPError.unavailable))
                default:
                    break
                }
            }
            listener.start(queue: .global(qos: .userInitiated))
        }

        state.withLock { $0.listener = listener }
    }

    public func stop() async {
        let listener = state.withLock { state in
            let listener = state.listener
            state.listener = nil
            return listener
        }
        if let listener { await Self.cancelAndWait(listener) }
        await connections.closeAll()
        logger.info("HAP server stopped")
    }

    /// Cancel a listener and return once it has released its port.
    private static func cancelAndWait(_ listener: NWListener) async {
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            let resumed = Mutex(false)
            listener.stateUpdateHandler = { state in
                switch state {
                case .cancelled, .failed:
                    let first = resumed.withLock { done in
                        defer { done = true }
                        return !done
                    }
                    if first { continuation.resume() }
                default:
                    break
                }
            }
            // A listener that already failed or was cancelled reports nothing more.
            switch listener.state {
            case .cancelled, .failed:
                let first = resumed.withLock { done in
                    defer { done = true }
                    return !done
                }
                if first { continuation.resume() }
            default:
                listener.cancel()
            }
        }
    }

    // MARK: - Connection Handling

    private func handleNewConnection(_ nwConnection: NWConnection) {
        let connectionLogger = logger
        let connection = connections.open(
            send: { data in
                nwConnection.send(content: data, completion: .contentProcessed { error in
                    if let error {
                        connectionLogger.debug("HAP connection send error: \(error)")
                    }
                })
            },
            close: {
                // Finish after anything already queued (a response announcing the
                // close), then cancel; cancel outright if the peer never drains.
                nwConnection.send(
                    content: nil,
                    contentContext: .finalMessage,
                    isComplete: true,
                    completion: .contentProcessed { _ in nwConnection.cancel() }
                )
                DispatchQueue.global().asyncAfter(deadline: .now() + 2) { nwConnection.cancel() }
            }
        )
        let connectionID = connection.id
        logger.debug("New HAP connection \(connectionID)")

        // Inbound chunks are handled one at a time, in arrival order.
        let (chunks, continuation) = AsyncStream.makeStream(of: Data.self)
        Task {
            for await chunk in chunks {
                await connection.receive(chunk)
            }
        }

        let closed: @Sendable () -> Void = { [weak self] in
            continuation.finish()
            guard let self else { return }
            Task { await self.connections.remove(connectionID) }
        }

        nwConnection.stateUpdateHandler = { [logger] state in
            switch state {
            case .ready:
                logger.debug("Connection \(connectionID) ready")
                Self.receive(on: nwConnection, into: continuation, connectionID: connectionID, logger: logger)
            case .failed(let error):
                logger.debug("Connection \(connectionID) failed: \(error)")
                nwConnection.cancel()
            case .cancelled:
                logger.debug("Connection \(connectionID) cancelled")
                closed()
            default:
                break
            }
        }

        nwConnection.start(queue: .global(qos: .userInitiated))
    }

    private static func receive(
        on nwConnection: NWConnection,
        into continuation: AsyncStream<Data>.Continuation,
        connectionID: Int,
        logger: Logger
    ) {
        nwConnection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { content, _, isComplete, error in
            if let data = content, !data.isEmpty {
                continuation.yield(data)
            }

            if isComplete {
                nwConnection.cancel()
            } else if let error {
                logger.debug("Connection \(connectionID) receive error: \(error)")
                nwConnection.cancel()
            } else {
                receive(on: nwConnection, into: continuation, connectionID: connectionID, logger: logger)
            }
        }
    }
}
#endif
