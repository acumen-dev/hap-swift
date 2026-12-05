// HAPConnectionServer.swift
// Copyright 2026 Monagle Pty Ltd

// MARK: - HAPConnectionServer

/// A TCP server that hands each accepted connection to a ``HAPConnectionRegistry``.
///
/// The platform transports (Network.framework, SwiftNIO) differ only in their
/// sockets; pairing, sessions, requests and events are handled by the registry's
/// ``HAPConnection``s, and ``HAPBridgeService`` drives the server.
public protocol HAPConnectionServer: AnyObject, Sendable {
    /// The open connections, through which events are delivered.
    var connections: HAPConnectionRegistry { get }

    /// The TCP port the server is listening on. Zero until ``start(port:)`` completes.
    var listeningPort: UInt16 { get }

    /// Listen on `port`, or a port the system picks when it is zero.
    func start(port: UInt16) async throws

    /// Stop listening and close every open connection.
    func stop() async
}
