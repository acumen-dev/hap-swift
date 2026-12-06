// RecordingServiceDiscovery.swift
// Copyright 2026 Monagle Pty Ltd

import Foundation
import Synchronization
import MDNSCore

// MARK: - RecordingServiceDiscovery

/// A `ServiceDiscovery` that touches no network: it records every advertisement
/// and lets a test wait for one that matches.
package final class RecordingServiceDiscovery: ServiceDiscovery, Sendable {
    package enum Event: Sendable {
        case advertised(ServiceRecord)
        case stopped
    }

    private struct Waiter {
        let matches: @Sendable (ServiceRecord) -> Bool
        var remaining: Int
        let continuation: CheckedContinuation<ServiceRecord, any Error>
    }

    package struct AdvertiseFailure: Error {}

    private struct State {
        var failuresToInject = 0
        var events: [Event] = []
        var waiters: [UUID: Waiter] = [:]
    }

    private let state = Mutex(State())

    /// - Parameter failingFirst: How many advertisements throw before they succeed.
    package init(failingFirst failures: Int = 0) {
        state.withLock { $0.failuresToInject = failures }
    }

    /// Everything advertised or stopped, oldest first.
    package var events: [Event] {
        state.withLock { $0.events }
    }

    /// Every record advertised, oldest first.
    package var advertisedRecords: [ServiceRecord] {
        events.compactMap { if case .advertised(let record) = $0 { record } else { nil } }
    }

    /// Return the `occurrence`th record, already advertised or still to come, that
    /// matches. `matches` must not call back into the discovery. Throws
    /// `CancellationError` if the waiting task is cancelled first (a test's time
    /// limit), so a missing advertisement fails the test rather than hanging it.
    package func waitForAdvertisement(
        occurrence: Int = 1,
        where matches: @escaping @Sendable (ServiceRecord) -> Bool
    ) async throws -> ServiceRecord {
        let id = UUID()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                enum Outcome { case ready(ServiceRecord), cancelled, waiting }
                let outcome: Outcome = state.withLock { state in
                    var remaining = occurrence
                    for case .advertised(let record) in state.events where matches(record) {
                        remaining -= 1
                        if remaining == 0 { return .ready(record) }
                    }
                    if Task.isCancelled { return .cancelled }
                    state.waiters[id] = Waiter(matches: matches, remaining: remaining, continuation: continuation)
                    return .waiting
                }
                switch outcome {
                case .ready(let record): continuation.resume(returning: record)
                case .cancelled: continuation.resume(throwing: CancellationError())
                case .waiting: break
                }
            }
        } onCancel: {
            let waiter = state.withLock { $0.waiters.removeValue(forKey: id) }
            waiter?.continuation.resume(throwing: CancellationError())
        }
    }

    // MARK: - ServiceDiscovery

    package func advertise(service: ServiceRecord) async throws {
        let fail = state.withLock { state in
            guard state.failuresToInject > 0 else { return false }
            state.failuresToInject -= 1
            return true
        }
        if fail { throw AdvertiseFailure() }
        let resumed: [CheckedContinuation<ServiceRecord, any Error>] = state.withLock { state in
            state.events.append(.advertised(service))
            var due: [CheckedContinuation<ServiceRecord, any Error>] = []
            for (key, var waiter) in state.waiters where waiter.matches(service) {
                waiter.remaining -= 1
                if waiter.remaining == 0 {
                    state.waiters.removeValue(forKey: key)
                    due.append(waiter.continuation)
                } else {
                    state.waiters[key] = waiter
                }
            }
            return due
        }
        for continuation in resumed { continuation.resume(returning: service) }
    }

    package func browse(serviceType: ServiceType) -> AsyncStream<ServiceRecord> {
        AsyncStream { $0.finish() }
    }

    package func resolve(_ record: ServiceRecord) async throws -> NetworkAddress {
        NetworkAddress(host: "127.0.0.1", port: record.port)
    }

    package func stopAdvertising() async {
        state.withLock { $0.events.append(.stopped) }
    }
}
