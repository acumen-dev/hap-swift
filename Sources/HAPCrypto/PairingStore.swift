// PairingStore.swift
// Copyright 2026 Monagle Pty Ltd

import Foundation

// MARK: - PairingRecord

/// One paired controller: its pairing identifier, long-term public key and permissions.
public struct PairingRecord: Sendable, Equatable {
    public let identifier: String
    public let publicKey: Data
    /// Whether the controller is an admin: only admins may add, remove or list pairings.
    public let isAdmin: Bool

    public init(identifier: String, publicKey: Data, isAdmin: Bool) {
        self.identifier = identifier
        self.publicKey = publicKey
        self.isAdmin = isAdmin
    }
}

// MARK: - PairingStore Protocol

public protocol PairingStore: Sendable {
    func store(controllerIdentifier: String, publicKey: Data) async throws
    func publicKey(for controllerIdentifier: String) async throws -> Data?
    func remove(controllerIdentifier: String) async throws
    func listPairings() async throws -> [(identifier: String, publicKey: Data)]
    var isPaired: Bool { get async }

    /// Store a pairing with its permissions.
    func store(controllerIdentifier: String, publicKey: Data, isAdmin: Bool) async throws

    /// Every pairing with its permissions.
    func pairingRecords() async throws -> [PairingRecord]

    /// Remove every pairing.
    func removeAllPairings() async throws
}

extension PairingStore {
    public func removeAllPairings() async throws {
        for pairing in try await listPairings() {
            try await remove(controllerIdentifier: pairing.identifier)
        }
    }

    /// The pairing for `controllerIdentifier`, if there is one.
    public func pairingRecord(for controllerIdentifier: String) async throws -> PairingRecord? {
        try await pairingRecords().first { $0.identifier == controllerIdentifier }
    }
}

// MARK: - InMemoryPairingStore

public actor InMemoryPairingStore: PairingStore {
    private var pairings: [String: PairingRecord] = [:]

    public init() {}

    /// Stores the pairing as an admin, or keeps the existing permissions of a
    /// pairing already stored under this identifier.
    public func store(controllerIdentifier: String, publicKey: Data) {
        let isAdmin = pairings[controllerIdentifier]?.isAdmin ?? true
        store(controllerIdentifier: controllerIdentifier, publicKey: publicKey, isAdmin: isAdmin)
    }

    public func store(controllerIdentifier: String, publicKey: Data, isAdmin: Bool) {
        pairings[controllerIdentifier] = PairingRecord(
            identifier: controllerIdentifier, publicKey: publicKey, isAdmin: isAdmin
        )
    }

    public func publicKey(for controllerIdentifier: String) -> Data? {
        pairings[controllerIdentifier]?.publicKey
    }

    public func remove(controllerIdentifier: String) {
        pairings.removeValue(forKey: controllerIdentifier)
    }

    public func listPairings() -> [(identifier: String, publicKey: Data)] {
        pairings.values.map { (identifier: $0.identifier, publicKey: $0.publicKey) }
    }

    public func pairingRecords() -> [PairingRecord] {
        Array(pairings.values)
    }

    public func removeAllPairings() {
        pairings.removeAll()
    }

    public var isPaired: Bool {
        !pairings.isEmpty
    }
}
