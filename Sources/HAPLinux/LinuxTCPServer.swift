// LinuxTCPServer.swift
// Copyright 2026 Monagle Pty Ltd

import Foundation
import Logging
import NIOCore
import NIOPosix
import Synchronization
import HAPCore
import HAPCrypto
import HAPTransport

// MARK: - LinuxTCPServer

/// HAP TCP server on SwiftNIO. Each accepted connection is handled by a
/// ``HAPConnection`` from ``connections``.
public final class LinuxTCPServer: HAPServer, HAPConnectionServer, Sendable {
    public let connections: HAPConnectionRegistry
    private let host: String
    private let group: any EventLoopGroup
    private let logger: Logger
    private let state = Mutex(State())

    private struct State {
        var channel: (any Channel)?
        var port: UInt16 = 0
    }

    /// - Parameters:
    ///   - host: The local address to listen on. The default, `"::"`, is every
    ///     interface over IPv6 and IPv4; where IPv6 is unavailable the server
    ///     falls back to `"0.0.0.0"`.
    ///   - group: The event loops to run on. Defaults to the process-wide
    ///     `MultiThreadedEventLoopGroup.singleton`, which is never shut down here.
    public init(
        bridge: HAPBridge,
        setupCode: String,
        identity: HAPIdentity,
        pairingStore: any PairingStore,
        deviceID: String,
        host: String = "::",
        group: (any EventLoopGroup)? = nil,
        logger: Logger = Logger(label: "hap.linux.tcp")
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
        self.group = group ?? MultiThreadedEventLoopGroup.singleton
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
            defer { state.channel = nil; state.port = 0 }
            return state.channel
        }
        if let previous {
            logger.debug("HAP server restarting: closing the previous listener")
            try? await previous.close()
        }
        connections.reopen()

        let channel: any Channel
        do {
            channel = try await bind(host: host, port: port)
        } catch where host == "::" {
            logger.debug("HAP server could not bind [::]:\(port) (\(error)); trying 0.0.0.0")
            channel = try await bind(host: "0.0.0.0", port: port)
        }

        let actualPort = channel.localAddress?.port.map { UInt16($0) } ?? 0
        state.withLock { state in
            state.channel = channel
            state.port = actualPort
        }
        logger.info("HAP server listening on port \(actualPort)")
    }

    public func stop() async {
        let channel = state.withLock { state in
            let channel = state.channel
            state.channel = nil
            return channel
        }
        try? await channel?.close()
        await connections.closeAll()
        logger.info("HAP server stopped")
    }

    // MARK: - Private

    private func bind(host: String, port: UInt16) async throws -> any Channel {
        let connections = self.connections
        let logger = self.logger
        return try await ServerBootstrap(group: group)
            .serverChannelOption(.backlog, value: 256)
            .serverChannelOption(.socketOption(.so_reuseaddr), value: 1)
            .childChannelOption(.tcpOption(.tcp_nodelay), value: 1)
            .childChannelOption(.maxMessagesPerRead, value: 16)
            .childChannelInitializer { channel in
                channel.eventLoop.makeCompletedFuture {
                    try channel.pipeline.syncOperations.addHandler(
                        HAPChannelHandler(connections: connections, logger: logger)
                    )
                }
            }
            .bind(host: host, port: Int(port))
            .get()
    }
}

// MARK: - HAPChannelHandler

/// Bridges one NIO child channel to a ``HAPConnection``. Used only on its
/// channel's event loop.
private final class HAPChannelHandler: ChannelInboundHandler {
    typealias InboundIn = ByteBuffer

    private let connections: HAPConnectionRegistry
    private let logger: Logger
    private var connectionID: Int?
    private var chunks: AsyncStream<Data>.Continuation?

    init(connections: HAPConnectionRegistry, logger: Logger) {
        self.connections = connections
        self.logger = logger
    }

    func channelActive(context: ChannelHandlerContext) {
        let channel = context.channel
        let connection = connections.open(
            send: { data in
                channel.writeAndFlush(ByteBuffer(bytes: data), promise: nil)
            },
            close: {
                channel.close(promise: nil)
            }
        )
        connectionID = connection.id
        logger.debug("New HAP connection \(connection.id)")

        // Inbound chunks are handled one at a time, in arrival order.
        let (stream, continuation) = AsyncStream.makeStream(of: Data.self)
        chunks = continuation
        Task {
            for await chunk in stream {
                await connection.receive(chunk)
            }
        }

        context.fireChannelActive()
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let buffer = unwrapInboundIn(data)
        chunks?.yield(Data(buffer.readableBytesView))
    }

    func channelInactive(context: ChannelHandlerContext) {
        chunks?.finish()
        chunks = nil
        if let connectionID {
            logger.debug("Connection \(connectionID) closed")
            let connections = self.connections
            Task { await connections.remove(connectionID) }
        }
        context.fireChannelInactive()
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        logger.debug("Connection error: \(error)")
        context.close(promise: nil)
    }
}
