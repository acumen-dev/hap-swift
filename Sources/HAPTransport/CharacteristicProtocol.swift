// CharacteristicProtocol.swift
// Copyright 2026 Monagle Pty Ltd

import Foundation
import HAPCore
import HAPCrypto
import Logging

// MARK: - HAPDisconnect

/// Connections a request requires closed once its response has been sent.
public enum HAPDisconnect: Sendable, Equatable {
    case none
    /// Every connection verified as one of these controllers.
    case controllers(Set<String>)
    /// Every connection.
    case all
}

// MARK: - HAPRequestResult

public struct HAPRequestResult: Sendable {
    public let response: HTTPResponse
    public let disconnect: HAPDisconnect

    public init(response: HTTPResponse, disconnect: HAPDisconnect = .none) {
        self.response = response
        self.disconnect = disconnect
    }
}

// MARK: - CharacteristicProtocol

public struct CharacteristicProtocol: Sendable {
    private let bridge: HAPBridge
    private let pairingStateMachine: PairingStateMachine
    private let pairVerifyStateMachine: PairVerifyStateMachine
    private let pairingStore: any PairingStore
    private let identity: HAPIdentity
    private let onPairingChange: (@Sendable () async -> Void)?
    let connectionID: Int
    private let logger = Logger(label: "hap.characteristic")

    public init(
        bridge: HAPBridge,
        pairingStateMachine: PairingStateMachine,
        pairVerifyStateMachine: PairVerifyStateMachine,
        pairingStore: any PairingStore,
        identity: HAPIdentity,
        connectionID: Int = 0,
        onPairingChange: (@Sendable () async -> Void)? = nil
    ) {
        self.bridge = bridge
        self.pairingStateMachine = pairingStateMachine
        self.pairVerifyStateMachine = pairVerifyStateMachine
        self.pairingStore = pairingStore
        self.identity = identity
        self.connectionID = connectionID
        self.onPairingChange = onPairingChange
    }

    /// Handle a request with no verified controller. `/pairings` is refused.
    public func handleRequest(_ request: HTTPRequest) async throws -> HTTPResponse {
        try await handle(request, controllerID: nil).response
    }

    /// Handle a request from the controller verified on this connection.
    ///
    /// - Parameter controllerID: The pairing identifier pair-verify established,
    ///   or `nil` before pair-verify. `/pairings` requires an admin.
    public func handle(_ request: HTTPRequest, controllerID: String?) async throws -> HAPRequestResult {
        logger.debug("\(request.method) \(request.path) (\(request.body.count) bytes)")
        switch (request.method, request.path) {
        case ("POST", "/pairings"):
            return try await handlePairings(request, controllerID: controllerID)
        default:
            return HAPRequestResult(response: try await handleOther(request))
        }
    }

    private func handleOther(_ request: HTTPRequest) async throws -> HTTPResponse {
        switch (request.method, request.path) {
        case ("POST", "/pair-setup"):
            return try await handlePairSetup(request)
        case ("POST", "/pair-verify"):
            return try await handlePairVerify(request)
        case ("GET", "/accessories"):
            return try await handleGetAccessories()
        case ("GET", let path) where path.hasPrefix("/characteristics"):
            return try await handleGetCharacteristics(request)
        case ("PUT", "/characteristics"):
            return try await handlePutCharacteristics(request)
        case ("PUT", "/prepare"):
            return try handlePrepare(request)
        default:
            logger.warning("Unhandled request: \(request.method) \(request.path)")
            return HTTPProtocol.errorResponse(status: 404, message: "Not Found")
        }
    }

    // MARK: - Pair Setup

    private func handlePairSetup(_ request: HTTPRequest) async throws -> HTTPResponse {
        let wasComplete = await pairingStateMachine.isComplete
        let responseData = try await pairingStateMachine.handleRequest(request.body)
        if !wasComplete, await pairingStateMachine.isComplete {
            // The accessory is now paired: advertise `sf=0`.
            await onPairingChange?()
        }
        return HTTPProtocol.okResponse(body: responseData, contentType: HTTPProtocol.pairingTLV8)
    }

    // MARK: - Pair Verify

    private func handlePairVerify(_ request: HTTPRequest) async throws -> HTTPResponse {
        let responseData = try await pairVerifyStateMachine.handleRequest(request.body)
        return HTTPProtocol.okResponse(body: responseData, contentType: HTTPProtocol.pairingTLV8)
    }

    // MARK: - POST /pairings (Add / Remove / List)

    /// Only an admin controller may add, remove or list pairings (HAP spec §5.10–5.12).
    private func handlePairings(_ request: HTTPRequest, controllerID: String?) async throws -> HAPRequestResult {
        guard let controllerID,
              let caller = try await pairingStore.pairingRecord(for: controllerID),
              caller.isAdmin else {
            logger.warning("POST /pairings: refused — the caller is not a verified admin")
            return HAPRequestResult(response: pairingsErrorResponse(error: .authentication))
        }

        let items = try TLV8.decode(request.body)
        guard let methodData = items.first(where: { $0.type == TLV8Type.method.rawValue })?.value,
              let method = methodData.first else {
            logger.warning("POST /pairings: missing method TLV")
            return HAPRequestResult(response: pairingsErrorResponse(error: .unknown))
        }

        switch method {
        case 3: return HAPRequestResult(response: try await handleAddPairing(items))
        case 4: return try await handleRemovePairing(items)
        case 5: return HAPRequestResult(response: try await handleListPairings())
        default:
            logger.warning("POST /pairings: unknown method \(method)")
            return HAPRequestResult(response: pairingsErrorResponse(error: .unknown))
        }
    }

    private func handleAddPairing(_ items: [TLV8.Item]) async throws -> HTTPResponse {
        guard let identifierData = items.first(where: { $0.type == TLV8Type.identifier.rawValue })?.value,
              let identifier = String(data: identifierData, encoding: .utf8),
              let publicKey = items.first(where: { $0.type == TLV8Type.publicKey.rawValue })?.value else {
            logger.warning("POST /pairings Add: missing identifier or public key")
            return pairingsErrorResponse(error: .unknown)
        }

        let permissions = items.first(where: { $0.type == TLV8Type.permissions.rawValue })?.value.first ?? 0
        let isAdmin = permissions & 0x01 != 0

        if let existing = try await pairingStore.pairingRecord(for: identifier),
           existing.publicKey != publicKey {
            // The same identifier with another key is not the same controller.
            logger.warning("POST /pairings Add: '\(identifier)' is already paired with a different key")
            return pairingsErrorResponse(error: .unknown)
        }

        logger.info("POST /pairings: Add pairing for '\(identifier)' (admin: \(isAdmin))")
        try await pairingStore.store(controllerIdentifier: identifier, publicKey: publicKey, isAdmin: isAdmin)
        await onPairingChange?()

        return HTTPProtocol.okResponse(
            body: TLV8.encode([(type: TLV8Type.state.rawValue, value: Data([2]))]),
            contentType: HTTPProtocol.pairingTLV8
        )
    }

    /// Remove a pairing, then close its connections. Removing the last admin
    /// removes every pairing and closes every connection.
    private func handleRemovePairing(_ items: [TLV8.Item]) async throws -> HAPRequestResult {
        guard let identifierData = items.first(where: { $0.type == TLV8Type.identifier.rawValue })?.value,
              let identifier = String(data: identifierData, encoding: .utf8) else {
            logger.warning("POST /pairings Remove: missing identifier")
            return HAPRequestResult(response: pairingsErrorResponse(error: .unknown))
        }

        logger.info("POST /pairings: Remove pairing for '\(identifier)'")
        try await pairingStore.remove(controllerIdentifier: identifier)

        var disconnect = HAPDisconnect.controllers([identifier])
        let remaining = try await pairingStore.pairingRecords()
        if !remaining.contains(where: \.isAdmin) {
            if !remaining.isEmpty {
                logger.info("POST /pairings: the last admin was removed — removing every pairing")
                try await pairingStore.removeAllPairings()
            }
            disconnect = .all
        }
        await onPairingChange?()

        return HAPRequestResult(
            response: HTTPProtocol.okResponse(
                body: TLV8.encode([(type: TLV8Type.state.rawValue, value: Data([2]))]),
                contentType: HTTPProtocol.pairingTLV8
            ),
            disconnect: disconnect
        )
    }

    private func handleListPairings() async throws -> HTTPResponse {
        let pairings = try await pairingStore.pairingRecords().sorted { $0.identifier < $1.identifier }
        logger.debug("POST /pairings: List (\(pairings.count) pairing(s))")

        var tlvItems: [TLV8.Item] = [
            (type: TLV8Type.state.rawValue, value: Data([2])),
        ]
        for (index, pairing) in pairings.enumerated() {
            if index > 0 {
                tlvItems.append((type: TLV8Type.separator.rawValue, value: Data()))
            }
            tlvItems.append((type: TLV8Type.identifier.rawValue, value: Data(pairing.identifier.utf8)))
            tlvItems.append((type: TLV8Type.publicKey.rawValue, value: pairing.publicKey))
            tlvItems.append((type: TLV8Type.permissions.rawValue, value: Data([pairing.isAdmin ? 0x01 : 0x00])))
        }

        return HTTPProtocol.okResponse(
            body: TLV8.encode(tlvItems),
            contentType: HTTPProtocol.pairingTLV8
        )
    }

    private func pairingsErrorResponse(error: TLV8ErrorCode) -> HTTPResponse {
        let tlv = TLV8.encode([
            (type: TLV8Type.state.rawValue, value: Data([2])),
            (type: TLV8Type.error.rawValue, value: Data([error.rawValue])),
        ])
        return HTTPProtocol.okResponse(body: tlv, contentType: HTTPProtocol.pairingTLV8)
    }

    // MARK: - PUT /prepare (Timed Writes)

    /// HAP timed writes: iOS sends PUT /prepare before writing security-sensitive
    /// characteristics (alarm, lock). We acknowledge the prepare and accept the
    /// subsequent PUT /characteristics unconditionally — as a software bridge we
    /// don't need to enforce the TTL window.
    private func handlePrepare(_ request: HTTPRequest) throws -> HTTPResponse {
        logger.debug("PUT /prepare: \(request.body.count) bytes")
        let json = try JSONSerialization.data(withJSONObject: ["status": 0])
        return HTTPProtocol.okResponse(body: json, contentType: HTTPProtocol.hapJSON)
    }

    // MARK: - GET /accessories

    private func handleGetAccessories() async throws -> HTTPResponse {
        let accessories = await bridge.accessoryDatabase()
        let json = encodeAccessoryDatabase(accessories)
        if let str = String(data: json, encoding: .utf8) {
            logger.debug("GET /accessories (\(accessories.count) accessories)")
            logger.trace("GET /accessories body:\n\(str)")
        }
        return HTTPProtocol.okResponse(body: json, contentType: HTTPProtocol.hapJSON)
    }

    // MARK: - GET /characteristics?id=AID.IID,...

    private func handleGetCharacteristics(_ request: HTTPRequest) async throws -> HTTPResponse {
        guard let queryStart = request.path.firstIndex(of: "?") else {
            return HTTPProtocol.errorResponse(status: 400, message: "Bad Request")
        }

        let query = request.path[request.path.index(after: queryStart)...]
        guard query.hasPrefix("id=") else {
            return HTTPProtocol.errorResponse(status: 400, message: "Bad Request")
        }

        let idsString = query.dropFirst(3)  // Remove "id="
        let ids = idsString.split(separator: ",")

        var characteristics: [[String: Any]] = []
        for id in ids {
            let parts = id.split(separator: ".")
            guard parts.count == 2,
                  let aid = UInt64(parts[0]),
                  let iid = UInt64(parts[1]) else {
                continue
            }

            var charDict: [String: Any] = ["aid": aid, "iid": iid]
            if let value = await bridge.readCharacteristic(aid: aid, iid: iid) {
                charDict["value"] = encodeValue(value)
            } else {
                charDict["status"] = HAPStatus.resourceDoesNotExist.rawValue
            }
            characteristics.append(charDict)
        }

        let responseDict: [String: Any] = ["characteristics": characteristics]
        let json = try JSONSerialization.data(withJSONObject: responseDict)
        return HTTPProtocol.okResponse(body: json, contentType: HTTPProtocol.hapJSON)
    }

    // MARK: - PUT /characteristics

    /// Each characteristic gets its own status: 204 when all succeed, otherwise
    /// 207 Multi-Status listing every characteristic's status (HAP spec §6.7.2).
    private func handlePutCharacteristics(_ request: HTTPRequest) async throws -> HTTPResponse {
        guard let parsed = try? JSONSerialization.jsonObject(with: request.body) as? [String: Any],
              let characteristics = parsed["characteristics"] as? [[String: Any]] else {
            logger.warning("PUT /characteristics: failed to parse JSON body (\(request.body.count) bytes)")
            return HTTPProtocol.errorResponse(status: 400, message: "Bad Request")
        }

        logger.debug("PUT /characteristics: \(characteristics.count) characteristic(s)")

        var statuses: [(aid: UInt64, iid: UInt64, status: HAPStatus)] = []
        for charDict in characteristics {
            guard let aid = Self.uint64(charDict["aid"]), let iid = Self.uint64(charDict["iid"]) else {
                logger.warning("PUT /characteristics: skipping entry with missing aid/iid")
                continue
            }
            statuses.append((aid, iid, await write(charDict, aid: aid, iid: iid)))
        }

        guard statuses.contains(where: { $0.status != .success }) else {
            return HTTPProtocol.noContentResponse()
        }
        let body: [String: Any] = [
            "characteristics": statuses.map { ["aid": $0.aid, "iid": $0.iid, "status": $0.status.rawValue] },
        ]
        return HTTPResponse(
            statusCode: 207,
            statusMessage: "Multi-Status",
            headers: [(name: "Content-Type", value: HTTPProtocol.hapJSON)],
            body: try JSONSerialization.data(withJSONObject: body)
        )
    }

    /// Apply one entry of a PUT /characteristics request and return its status.
    private func write(_ charDict: [String: Any], aid: UInt64, iid: UInt64) async -> HAPStatus {
        // Event subscription (ev: true/false) — register/unregister for push notifications
        if let ev = charDict["ev"] as? Bool ?? (charDict["ev"] as? Int).map({ $0 != 0 }) {
            if ev {
                await bridge.subscribe(connectionID: connectionID, aid: aid, iid: iid)
            } else {
                await bridge.unsubscribe(connectionID: connectionID, aid: aid, iid: iid)
            }
            logger.debug("PUT /characteristics: aid=\(aid) iid=\(iid) ev=\(ev) (connection \(connectionID))")
        }

        guard let rawValue = charDict["value"] else {
            logger.trace("PUT /characteristics: aid=\(aid) iid=\(iid) no value field (keys: \(Array(charDict.keys)))")
            return .success
        }
        guard let value = decodeValue(rawValue) else {
            logger.warning("PUT /characteristics: aid=\(aid) iid=\(iid) could not decode value (type: \(type(of: rawValue)))")
            return .invalidValueInRequest
        }
        logger.debug("PUT /characteristics: write aid=\(aid) iid=\(iid) value=\(value)")
        do {
            try await bridge.writeCharacteristic(aid: aid, iid: iid, value: value)
            return .success
        } catch HAPError.notFound {
            return .resourceDoesNotExist
        } catch HAPError.readOnly {
            return .readOnly
        } catch HAPError.invalidValue {
            logger.warning("PUT /characteristics: aid=\(aid) iid=\(iid) rejected value \(value) for the characteristic's format")
            return .invalidValueInRequest
        } catch {
            logger.error("PUT /characteristics: aid=\(aid) iid=\(iid) write handler failed: \(error)")
            return .communicationFailure
        }
    }

    private static func uint64(_ raw: Any?) -> UInt64? {
        if let v = raw as? UInt64 { return v }
        if let v = raw as? Int { return UInt64(exactly: v) }
        return nil
    }

    // MARK: - JSON Encoding

    private func encodeAccessoryDatabase(_ accessories: [HAPAccessory]) -> Data {
        var accessoryList: [[String: Any]] = []

        for accessory in accessories {
            var serviceList: [[String: Any]] = []

            for service in accessory.services {
                var charList: [[String: Any]] = []

                for char in service.characteristics {
                    var charDict: [String: Any] = [
                        "iid": char.iid,
                        "type": char.type.rawValue,
                        "perms": char.permissions.map(\.rawValue),
                        "format": char.format.rawValue,
                    ]
                    if let value = char.value {
                        charDict["value"] = encodeValue(value)
                    }
                    if let v = char.minValue { charDict["minValue"] = v }
                    if let v = char.maxValue { charDict["maxValue"] = v }
                    if let v = char.minStep { charDict["minStep"] = v }
                    if let v = char.unit { charDict["unit"] = v.rawValue }
                    if let v = char.validValues { charDict["valid-values"] = v }
                    charList.append(charDict)
                }

                serviceList.append([
                    "iid": service.iid,
                    "type": service.type.rawValue,
                    "characteristics": charList,
                ])
            }

            accessoryList.append([
                "aid": accessory.aid,
                "services": serviceList,
            ])
        }

        let json: [String: Any] = ["accessories": accessoryList]
        return (try? JSONSerialization.data(withJSONObject: json)) ?? Data()
    }

    private func encodeValue(_ value: HAPCharacteristicValue) -> Any {
        switch value {
        case .bool(let v): return v
        case .uint8(let v): return v
        case .uint16(let v): return v
        case .uint32(let v): return v
        case .int32(let v): return v
        case .float(let v): return v
        case .string(let v): return v
        case .data(let v): return v.base64EncodedString()
        case .tlv8(let v): return v.base64EncodedString()
        }
    }

    /// Decode a JSON value from a write. Numbers become the narrowest integer case
    /// that holds them, or `.float`; ``HAPBridge/writeCharacteristic(aid:iid:value:)``
    /// then converts the value to the characteristic's own format, so the choice here
    /// needn't be right, only lossless.
    private func decodeValue(_ raw: Any) -> HAPCharacteristicValue? {
        if let number = raw as? NSNumber {
            #if canImport(Darwin)
            // A genuine JSON boolean. Elsewhere `true` and `1` decode alike, which the
            // conversion to the characteristic's format handles.
            if CFGetTypeID(number) == CFBooleanGetTypeID() {
                return .bool(number.boolValue)
            }
            #endif
            let d = number.doubleValue
            guard d.isFinite else { return nil }
            if let i = Int64(exactly: d) {
                if let v = UInt8(exactly: i) { return .uint8(v) }
                if let v = UInt16(exactly: i) { return .uint16(v) }
                if let v = UInt32(exactly: i) { return .uint32(v) }
                if let v = Int32(exactly: i) { return .int32(v) }
            }
            return .float(d)
        }
        if let v = raw as? String { return .string(v) }
        return nil
    }
}
