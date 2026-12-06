// TestController.swift
// Copyright 2026 Monagle Pty Ltd

import Foundation
import NIOCore
import NIOPosix
import HAPCore
import HAPCrypto
import HAPTestSupport

// MARK: - TestHTTPMessage

/// A parsed HTTP/1.1 response or HAP `EVENT/1.0` message.
struct TestHTTPMessage {
    let protocolName: String
    let status: Int
    let headers: [String: String]
    let body: Data

    var isEvent: Bool { protocolName == "EVENT/1.0" }

    var json: [String: Any]? {
        (try? JSONSerialization.jsonObject(with: body)) as? [String: Any]
    }

    /// Parse one complete message from the front of `data`, returning it and the bytes it used.
    static func parse(_ data: Data) throws -> (message: TestHTTPMessage, length: Int)? {
        let separator = Data([0x0D, 0x0A, 0x0D, 0x0A])
        guard let range = data.range(of: separator) else { return nil }
        guard let head = String(data: data[data.startIndex ..< range.lowerBound], encoding: .utf8) else {
            throw HAPTestError.malformedResponse
        }
        let lines = head.components(separatedBy: "\r\n")
        let statusLine = lines[0].split(separator: " ", maxSplits: 2)
        guard statusLine.count >= 2, let status = Int(statusLine[1]) else {
            throw HAPTestError.malformedResponse
        }
        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { continue }
            headers[line[..<colon].lowercased()] = line[line.index(after: colon)...]
                .trimmingCharacters(in: .whitespaces)
        }
        let length = Int(headers["content-length"] ?? "0") ?? 0
        let bodyStart = range.upperBound
        guard data.distance(from: bodyStart, to: data.endIndex) >= length else { return nil }
        let body = Data(data[bodyStart ..< data.index(bodyStart, offsetBy: length)])
        let message = TestHTTPMessage(
            protocolName: String(statusLine[0]),
            status: status,
            headers: headers,
            body: body
        )
        return (message, data.distance(from: data.startIndex, to: bodyStart) + length)
    }
}

// MARK: - TestController

/// A HomeKit controller on one TCP connection: pair-setup, pair-verify, then
/// encrypted requests and events. Used from one task at a time.
final class TestController {
    let simulator: HAPControllerSimulator
    private let channel: any Channel
    private var incoming: AsyncStream<Data>.Iterator
    private var raw = Data()
    private var plaintext = Data()
    private var session: ControllerSession?
    private var pendingEvents: [TestHTTPMessage] = []

    /// The largest plaintext length of any frame received, and how many frames arrived.
    private(set) var largestFrame = 0
    private(set) var framesReceived = 0

    private init(simulator: HAPControllerSimulator, channel: any Channel, incoming: AsyncStream<Data>) {
        self.simulator = simulator
        self.channel = channel
        self.incoming = incoming.makeAsyncIterator()
    }

    /// Connect to `127.0.0.1:port` as `simulator`'s controller.
    static func connect(port: UInt16, as simulator: HAPControllerSimulator) async throws -> TestController {
        let (stream, continuation) = AsyncStream.makeStream(of: Data.self)
        let channel = try await ClientBootstrap(group: MultiThreadedEventLoopGroup.singleton)
            .channelInitializer { channel in
                channel.eventLoop.makeCompletedFuture {
                    try channel.pipeline.syncOperations.addHandler(Forwarder(continuation: continuation))
                }
            }
            .connect(host: "127.0.0.1", port: Int(port))
            .get()
        return TestController(simulator: simulator, channel: channel, incoming: stream)
    }

    func close() async {
        try? await channel.close()
    }

    // MARK: - Plaintext phase

    /// Send any request before the session is encrypted and return the response.
    func plainRequest(_ method: String, _ path: String, body: Data = Data(), contentType: String? = nil) async throws -> TestHTTPMessage {
        var head = "\(method) \(path) HTTP/1.1\r\n"
        if let contentType { head += "Content-Type: \(contentType)\r\n" }
        head += "Content-Length: \(body.count)\r\n\r\n"
        var bytes = Data(head.utf8)
        bytes.append(body)
        try await write(bytes)
        while true {
            if let (message, length) = try TestHTTPMessage.parse(raw) {
                raw.removeFirst(length)
                return message
            }
            try await readMore()
        }
    }

    /// POST a TLV8 body before the session is encrypted and return the response body.
    func postTLV(_ path: String, _ body: Data) async throws -> Data {
        var request = "POST \(path) HTTP/1.1\r\n"
        request += "Content-Type: application/pairing+tlv8\r\n"
        request += "Content-Length: \(body.count)\r\n\r\n"
        var bytes = Data(request.utf8)
        bytes.append(body)
        try await write(bytes)

        while true {
            if let (message, length) = try TestHTTPMessage.parse(raw) {
                raw.removeFirst(length)
                guard message.status == 200 else { throw HAPTestError.pairingError }
                return message.body
            }
            try await readMore()
        }
    }

    /// Run pair-setup with `setupCode` and return the accessory's long-term public key.
    func pairSetup(setupCode: String) async throws -> Data {
        let m2 = try await postTLV("/pair-setup", simulator.buildM1())
        let (m3, _, sessionKey, serverProof) = try simulator.buildM3(fromM2: m2, setupCode: setupCode)
        let m4 = try await postTLV("/pair-setup", m3)
        try simulator.verifyM4(fromM4: m4, expectedServerProof: serverProof)
        let m6 = try await postTLV("/pair-setup", try simulator.buildM5(sessionKey: sessionKey))
        return try simulator.verifyM6(fromM6: m6, sessionKey: sessionKey)
    }

    /// Run pair-verify against `accessoryLTPK`; afterwards the connection is encrypted.
    func pairVerify(accessoryLTPK: Data) async throws {
        let (m1, ephemeral) = simulator.buildVerifyM1()
        let m2 = try await postTLV("/pair-verify", m1)
        let (m3, sharedSecret) = try simulator.buildVerifyM3(
            fromM2: m2, ephemeralPrivateKey: ephemeral, accessoryLTPK: accessoryLTPK
        )
        let m4 = try await postTLV("/pair-verify", m3)
        try simulator.verifyM4(m4)
        session = ControllerSession(sharedSecret: sharedSecret)
    }

    // MARK: - Encrypted phase

    /// Send an encrypted request and return its response, keeping any events
    /// that arrive first for ``nextEvent()``.
    func request(
        _ method: String,
        _ path: String,
        json: [String: Any]? = nil,
        tlv: Data? = nil
    ) async throws -> TestHTTPMessage {
        var head = "\(method) \(path) HTTP/1.1\r\nHost: test\r\n"
        var body = Data()
        if let json {
            body = try JSONSerialization.data(withJSONObject: json)
            head += "Content-Type: application/hap+json\r\nContent-Length: \(body.count)\r\n"
        } else if let tlv {
            body = tlv
            head += "Content-Type: application/pairing+tlv8\r\nContent-Length: \(body.count)\r\n"
        }
        head += "\r\n"
        var bytes = Data(head.utf8)
        bytes.append(body)
        guard session != nil else { throw HAPTestError.unexpectedState }
        try await write(try session!.encryptFrame(bytes))

        while true {
            let message = try await nextEncryptedMessage()
            if message.isEvent {
                pendingEvents.append(message)
            } else {
                return message
            }
        }
    }

    /// Encrypt `plaintext` as frames cut at `splits` (byte offsets) and send them
    /// in separate writes; the session must be encrypted.
    func sendEncryptedFrames(_ plaintext: Data, splits: [Int]) async throws {
        guard session != nil else { throw HAPTestError.unexpectedState }
        var start = 0
        for end in splits + [plaintext.count] {
            try await write(try session!.encryptFrame(Data(plaintext[start ..< end])))
            start = end
        }
    }

    /// Send bytes as they are, without encryption.
    func sendRaw(_ data: Data) async throws {
        try await write(data)
    }

    /// The next message (response or event) on the encrypted session.
    func nextMessage() async throws -> TestHTTPMessage {
        if !pendingEvents.isEmpty { return pendingEvents.removeFirst() }
        return try await nextEncryptedMessage()
    }

    /// The next EVENT/1.0 message pushed by the accessory.
    func nextEvent() async throws -> TestHTTPMessage {
        if !pendingEvents.isEmpty { return pendingEvents.removeFirst() }
        while true {
            let message = try await nextEncryptedMessage()
            if message.isEvent { return message }
        }
    }

    /// Wait until the accessory closes the connection.
    func waitForClose() async {
        while await incoming.next() != nil {}
    }

    // MARK: - Private

    private func write(_ data: Data) async throws {
        try await channel.writeAndFlush(ByteBuffer(bytes: data))
    }

    private func readMore() async throws {
        guard let chunk = await incoming.next() else { throw HAPTestError.connectionClosed }
        raw.append(chunk)
    }

    private func nextEncryptedMessage() async throws -> TestHTTPMessage {
        while true {
            if let (message, length) = try TestHTTPMessage.parse(plaintext) {
                plaintext.removeFirst(length)
                return message
            }
            if raw.count >= 2 {
                let frameLength = 2 + (Int(raw[raw.startIndex]) | Int(raw[raw.startIndex + 1]) << 8) + 16
                if raw.count >= frameLength {
                    largestFrame = max(largestFrame, frameLength - 18)
                    framesReceived += 1
                    plaintext.append(try session!.decryptFrame(Data(raw.prefix(frameLength))))
                    raw.removeFirst(frameLength)
                    continue
                }
            }
            try await readMore()
        }
    }
}

// MARK: - Forwarder

/// Hands every inbound chunk to an `AsyncStream`, finishing it when the channel closes.
private final class Forwarder: ChannelInboundHandler {
    typealias InboundIn = ByteBuffer

    private let continuation: AsyncStream<Data>.Continuation

    init(continuation: AsyncStream<Data>.Continuation) {
        self.continuation = continuation
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        continuation.yield(Data(unwrapInboundIn(data).readableBytesView))
    }

    func channelInactive(context: ChannelHandlerContext) {
        continuation.finish()
        context.fireChannelInactive()
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        context.close(promise: nil)
    }
}
