// PairSetupGate.swift
// Copyright 2026 Monagle Pty Ltd

import Synchronization

// MARK: - PairSetupGate

/// The pair-setup rules that span connections (HAP spec §5.6.1):
/// - only one pair-setup runs at a time; another gets `kTLVError_Busy`
/// - after ``maximumFailures`` failed attempts every pair-setup gets
///   `kTLVError_MaxTries`, until the accessory restarts
///
/// One gate is shared by every connection to an accessory.
public final class PairSetupGate: Sendable {
    /// Failed attempts allowed before pair-setup is refused for good.
    public static let maximumFailures = 100

    public enum Admission: Sendable, Equatable {
        case admitted
        case busy
        case maxTries
    }

    private struct State {
        var owner: Int?
        var failures = 0
    }

    private let state = Mutex(State())

    public init() {}

    /// The number of failed attempts so far.
    public var failures: Int {
        state.withLock { $0.failures }
    }

    /// Try to start a pair-setup on `connectionID`.
    public func begin(connectionID: Int) -> Admission {
        state.withLock { state in
            if state.failures >= Self.maximumFailures { return .maxTries }
            if let owner = state.owner, owner != connectionID { return .busy }
            state.owner = connectionID
            return .admitted
        }
    }

    /// The pair-setup on `connectionID` failed authentication: count it and let another start.
    public func fail(connectionID: Int) {
        state.withLock { state in
            state.failures += 1
            if state.owner == connectionID { state.owner = nil }
        }
    }

    /// The pair-setup on `connectionID` ended (completed, or its connection closed).
    public func end(connectionID: Int) {
        state.withLock { state in
            if state.owner == connectionID { state.owner = nil }
        }
    }
}
