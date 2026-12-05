// HAPCharacteristicValue.swift
// Copyright 2026 Monagle Pty Ltd

import Foundation

public enum HAPCharacteristicValue: Sendable, Equatable {
    case bool(Bool)
    case uint8(UInt8)
    case uint16(UInt16)
    case uint32(UInt32)
    case int32(Int32)
    case float(Double)
    case string(String)
    case data(Data)
    case tlv8(Data)

    /// Clamp numeric values to the given min/max bounds.
    /// Non-numeric values or nil bounds are returned unchanged.
    public func clamped(minValue: Double?, maxValue: Double?) -> HAPCharacteristicValue {
        switch self {
        case .uint8(let v):
            let clamped = Double(v)
                .clamped(min: minValue, max: maxValue)
            return .uint8(UInt8(clamped))
        case .uint16(let v):
            let clamped = Double(v)
                .clamped(min: minValue, max: maxValue)
            return .uint16(UInt16(clamped))
        case .uint32(let v):
            let clamped = Double(v)
                .clamped(min: minValue, max: maxValue)
            return .uint32(UInt32(clamped))
        case .int32(let v):
            let clamped = Double(v)
                .clamped(min: minValue, max: maxValue)
            return .int32(Int32(clamped))
        case .float(let v):
            return .float(v.clamped(min: minValue, max: maxValue))
        default:
            return self
        }
    }

    /// This value as a characteristic of `format` accepts it, or `nil` when it can't.
    ///
    /// Controllers send JSON, and JSON numbers carry no width, so a write arrives as
    /// whatever ``HAPCharacteristicValue`` the decoder chose. This is where it
    /// becomes the characteristic's own type:
    /// - `bool` accepts `true`/`false` and the numbers `0`/`1`
    /// - `uint8`, `uint16`, `uint32` and `int` accept integral numbers in range
    /// - `float` accepts any finite number
    /// - `string` accepts a string; `data` and `tlv8` accept bytes or base64
    ///
    /// A boolean counts as the number `0` or `1`, because not every platform's JSON
    /// decoder can tell `true` from `1`.
    public func coerced(to format: HAPFormat) -> HAPCharacteristicValue? {
        switch format {
        case .bool:
            if case .bool = self { return self }
            switch numericValue {
            case 0: return .bool(false)
            case 1: return .bool(true)
            default: return nil
            }
        case .uint8:
            return integralValue.flatMap(UInt8.init(exactly:)).map { .uint8($0) }
        case .uint16:
            return integralValue.flatMap(UInt16.init(exactly:)).map { .uint16($0) }
        case .uint32:
            return integralValue.flatMap(UInt32.init(exactly:)).map { .uint32($0) }
        case .int:
            return integralValue.flatMap(Int32.init(exactly:)).map { .int32($0) }
        case .float:
            return numericValue.map { .float($0) }
        case .string:
            if case .string = self { return self }
            return nil
        case .data, .tlv8:
            let bytes: Data?
            switch self {
            case .data(let d), .tlv8(let d): bytes = d
            case .string(let s): bytes = Data(base64Encoded: s)
            default: bytes = nil
            }
            return bytes.map { format == .data ? .data($0) : .tlv8($0) }
        }
    }

    /// The value as a finite number, if it is one (a boolean is `0` or `1`).
    public var numericValue: Double? {
        let value: Double
        switch self {
        case .bool(let v): value = v ? 1 : 0
        case .uint8(let v): value = Double(v)
        case .uint16(let v): value = Double(v)
        case .uint32(let v): value = Double(v)
        case .int32(let v): value = Double(v)
        case .float(let v): value = v
        case .string, .data, .tlv8: return nil
        }
        return value.isFinite ? value : nil
    }

    /// The value as an integer, if it is a whole number.
    private var integralValue: Int64? {
        numericValue.flatMap { Int64(exactly: $0) }
    }

    public var format: HAPFormat {
        switch self {
        case .bool: .bool
        case .uint8: .uint8
        case .uint16: .uint16
        case .uint32: .uint32
        case .int32: .int
        case .float: .float
        case .string: .string
        case .data: .data
        case .tlv8: .tlv8
        }
    }
}

// MARK: - Helpers

extension Double {
    func clamped(min minVal: Double?, max maxVal: Double?) -> Double {
        var result = self
        if let lo = minVal { result = Swift.max(result, lo) }
        if let hi = maxVal { result = Swift.min(result, hi) }
        return result
    }
}
