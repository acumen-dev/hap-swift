// HAPConnection.swift
// Copyright 2026 Monagle Pty Ltd

import Foundation
import Logging
import Synchronization
import HAPCore
import HAPCrypto

// MARK: - HAPConnectionConfiguration

/// What every connection to one accessory server shares.
public struct HAPConnectionConfiguration: Sendable {
    public let bridge: HAPBridge
    public let setupCode: String
    public let identity: HAPIdentity
    public let pairingStore: any PairingStore
    public let deviceID: String

    public init(
        bridge: HAPBridge,
        setupCode: String,
        identity: HAPIdentity,
        pairingStore: any PairingStore,
        deviceID: String
    ) {
        self.bridge = bridge
        self.setupCode = setupCode
        self.identity = identity
        self.pairingStore = pairingStore
        self.deviceID = deviceID
    }
}

// MARK: - HAPConnection

/// One controller connection, independent of the socket it arrives on.
///
/// A connection has its own pair-setup and pair-verify state machines and, once
/// pair-verify completes, its own session keys and verified controller. The
/// transport feeds it inbound bytes with ``receive(_:)`` and gives it a `send`
/// closure that queues bytes on the socket without suspending.
///
/// Rules enforced here, so a transport need not:
/// - Before pair-verify, only `POST /pair-setup` and `POST /pair-verify` are
///   handled; anything else gets 470 and does nothing.
/// - Outbound data is encrypted (split into 1024-byte frames) and handed to
///   `send` in one locked step, so a response and an event pushed at the same
///   moment reach the socket whole and in the order their counters were used.
/// - Inbound frames are decrypted into one plaintext stream and requests are cut
///   from it by `Content-Length`, so a request may span frames and a frame may
///   hold several requests.
/// - A frame that fails to decrypt, a malformed request or an oversized buffer
///   closes the connection.
///
/// The transport must call ``receive(_:)`` serially (one call at a time, in arrival order).
public final class HAPConnection: Sendable {
    /// The most unencrypted data buffered while waiting for a complete pairing request.
    public static let maximumPlaintextBuffer = 16 * 1024

    /// The most decrypted data buffered while waiting for a complete request.
    public static let maximumDecryptedBuffer = 256 * 1024

    /// Identifies this connection to ``HAPBridge``'s event subscriptions.
    public let id: Int

    private let characteristicProtocol: CharacteristicProtocol
    private let pairingStateMachine: PairingStateMachine
    private let pairVerifyStateMachine: PairVerifyStateMachine
    private let send: @Sendable (Data) -> Void
    private let close: @Sendable () -> Void
    private let disconnect: @Sendable (HAPDisconnect) async -> Void
    private let logger: Logger
    private let state = Mutex(State())

    private struct State {
        /// Bytes received and not yet consumed: a pairing request before
        /// pair-verify, a partial encrypted frame after.
        var raw = Data()
        /// Decrypted bytes not yet consumed by a complete request.
        var plaintext = Data()
        var cipher: HAPSessionCipher?
        var controllerID: String?
        var closed = false
    }

    /// - Parameters:
    ///   - id: The connection's ID, unique within its server.
    ///   - configuration: The accessory this connection talks to.
    ///   - pairSetupGate: Shared by every connection to the accessory.
    ///   - onPairingChange: Called after pairings are added or removed.
    ///   - logger: Where the connection logs.
    ///   - send: Queues bytes on the socket. Must not block or suspend.
    ///   - close: Closes the socket. Must not block or suspend.
    ///   - disconnect: Closes other connections a request requires closed (a
    ///     removed controller's), after its response has been sent.
    public init(
        id: Int,
        configuration: HAPConnectionConfiguration,
        pairSetupGate: PairSetupGate = PairSetupGate(),
        onPairingChange: (@Sendable () async -> Void)? = nil,
        logger: Logger,
        send: @escaping @Sendable (Data) -> Void,
        close: @escaping @Sendable () -> Void = {},
        disconnect: @escaping @Sendable (HAPDisconnect) async -> Void = { _ in }
    ) {
        self.id = id
        self.send = send
        self.close = close
        self.disconnect = disconnect
        self.logger = logger
        let pairing = PairingStateMachine(
            setupCode: configuration.setupCode,
            identity: configuration.identity,
            pairingStore: configuration.pairingStore,
            deviceID: configuration.deviceID,
            gate: pairSetupGate,
            connectionID: id
        )
        let pairVerify = PairVerifyStateMachine(
            identity: configuration.identity,
            pairingStore: configuration.pairingStore,
            deviceID: configuration.deviceID
        )
        self.pairingStateMachine = pairing
        self.pairVerifyStateMachine = pairVerify
        self.characteristicProtocol = CharacteristicProtocol(
            bridge: configuration.bridge,
            pairingStateMachine: pairing,
            pairVerifyStateMachine: pairVerify,
            pairingStore: configuration.pairingStore,
            identity: configuration.identity,
            connectionID: id,
            onPairingChange: onPairingChange
        )
    }

    /// Whether pair-verify has completed and the connection is encrypted.
    public var isEncrypted: Bool {
        state.withLock { $0.cipher != nil }
    }

    /// The pairing identifier of the controller pair-verify established, or `nil` before then.
    public var controllerID: String? {
        state.withLock { $0.controllerID }
    }

    /// Close the socket. Further input is ignored.
    public func shutDown() {
        let wasOpen = state.withLock { state in
            defer { state.closed = true }
            return !state.closed
        }
        if wasOpen { close() }
    }

    /// The socket has closed: release anything this connection held.
    public func connectionDidClose() async {
        state.withLock { $0.closed = true }
        await pairingStateMachine.connectionClosed()
    }

    // MARK: - Outgoing events

    /// Encrypt a pre-built EVENT/1.0 message with this connection's session keys
    /// and queue it. Does nothing before pair-verify has completed.
    public func sendEvent(_ eventData: Data) {
        sendEncrypted(eventData, what: "event")
    }

    // MARK: - Incoming data

    /// Append newly received bytes and handle every complete request they finish,
    /// sending each response as it is produced.
    public func receive(_ data: Data) async {
        let accepted = state.withLock { state -> Bool in
            guard !state.closed else { return false }
            state.raw.append(data)
            return true
        }
        guard accepted else { return }

        while true {
            switch nextRequest() {
            case .none:
                return
            case .fatal(let reason):
                logger.warning("Connection \(id): closing — \(reason)")
                shutDown()
                return
            case .encrypted(let request):
                let result = await handle(request, controllerID: controllerID)
                sendEncrypted(HTTPProtocol.serializeResponse(result.response), what: "response")
                if result.disconnect != .none {
                    await disconnect(result.disconnect)
                }
            case .plaintext(let request):
                guard request.method == "POST", request.path == "/pair-setup" || request.path == "/pair-verify" else {
                    logger.info("Connection \(id): \(request.method) \(request.path) before pair-verify — 470")
                    send(HTTPProtocol.serializeResponse(HTTPProtocol.connectionAuthorizationRequiredResponse()))
                    continue
                }
                let result = await handle(request, controllerID: nil)
                send(HTTPProtocol.serializeResponse(result.response))

                // If pair-verify just completed (M4 sent), promote this connection
                // to encrypted mode. All subsequent data from the controller is encrypted.
                if let keys = await pairVerifyStateMachine.sessionKeys(),
                   let controller = await pairVerifyStateMachine.verifiedControllerID() {
                    state.withLock { state in
                        if state.cipher == nil {
                            state.cipher = HAPSessionCipher(readKey: keys.readKey, writeKey: keys.writeKey)
                            state.controllerID = controller
                        }
                    }
                    logger.info("Connection \(id): session encryption established")
                }
            }
        }
    }

    // MARK: - Private

    private enum NextRequest {
        case none
        case fatal(String)
        case encrypted(HTTPRequest)
        case plaintext(HTTPRequest)
    }

    /// Take the next complete request off the buffers, decrypting every complete
    /// frame first once the session is encrypted.
    private func nextRequest() -> NextRequest {
        state.withLock { state in
            guard !state.closed else { return .none }

            if state.cipher != nil {
                while true {
                    do {
                        guard let frame = try state.cipher!.decryptFrame(from: &state.raw) else { break }
                        state.plaintext.append(frame)
                    } catch {
                        return .fatal("a frame failed to decrypt")
                    }
                }
                switch HTTPProtocol.parseRequestPrefix(from: state.plaintext) {
                case .incomplete:
                    return state.plaintext.count > Self.maximumDecryptedBuffer
                        ? .fatal("an incomplete request passed \(Self.maximumDecryptedBuffer) bytes")
                        : .none
                case .malformed:
                    return .fatal("a malformed request")
                case .request(let request, let length):
                    state.plaintext.removeFirst(length)
                    return .encrypted(request)
                }
            }

            // Before pair-verify: pairing requests in the clear.
            switch HTTPProtocol.parseRequestPrefix(from: state.raw) {
            case .incomplete:
                return state.raw.count > Self.maximumPlaintextBuffer
                    ? .fatal("an incomplete request passed \(Self.maximumPlaintextBuffer) bytes before pair-verify")
                    : .none
            case .malformed:
                return .fatal("a malformed request before pair-verify")
            case .request(let request, let length):
                state.raw.removeFirst(length)
                return .plaintext(request)
            }
        }
    }

    private func handle(_ request: HTTPRequest, controllerID: String?) async -> HAPRequestResult {
        do {
            return try await characteristicProtocol.handle(request, controllerID: controllerID)
        } catch {
            logger.error("Connection \(id): request handler error: \(error)")
            return HAPRequestResult(response: HTTPProtocol.errorResponse(status: 500, message: "Internal Server Error"))
        }
    }

    private func sendEncrypted(_ data: Data, what: String) {
        let id = self.id
        state.withLock { state in
            guard state.cipher != nil, !state.closed else { return }
            do {
                send(try state.cipher!.encrypt(data))
            } catch {
                logger.error("Connection \(id): \(what) encryption failed: \(error)")
            }
        }
    }
}
