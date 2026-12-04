import Foundation

/// Protocol-compliant application-layer XOR-FEC framing for WebTransport Datagrams
/// (RFC 9221, `draft-ietf-webtrans-http3-17` §4.5). Wire-identical to C99's
/// `wt_datagram_fec_*` ("FEC1" 12-byte little-endian header).
public struct WebTransportDatagramFECEncoder: Sendable {
    public static let headerSize = 12
    public static let maxK: UInt8 = 32
    public static let maxPayload = 1400
    private static let magic: UInt32 = 0x3143_4546  // "FEC1"

    public private(set) var stripeID: UInt32 = 0
    public let k: UInt8
    private var pos: UInt8 = 0
    private var lenXor: UInt16 = 0
    private var parity: [UInt8] = []

    public init(k: UInt8) {
        self.k = max(1, min(k, Self.maxK))
    }

    public mutating func encodeData(_ payload: Data) -> (frame: Data, parityReady: Bool) {
        var frame = Data(capacity: Self.headerSize + payload.count)
        appendU32LE(&frame, Self.magic)
        appendU32LE(&frame, stripeID)
        frame.append(k)
        frame.append(pos)
        appendU16LE(&frame, UInt16(payload.count))
        frame.append(payload)

        if parity.count < payload.count {
            parity.append(contentsOf: repeatElement(0, count: payload.count - parity.count))
        }
        for (i, byte) in payload.enumerated() {
            parity[i] ^= byte
        }
        lenXor ^= UInt16(payload.count)
        pos += 1
        return (frame, pos == k)
    }

    public mutating func encodeParity() -> Data {
        var frame = Data(capacity: Self.headerSize + parity.count)
        appendU32LE(&frame, Self.magic)
        appendU32LE(&frame, stripeID)
        frame.append(k)
        frame.append(k)
        appendU16LE(&frame, lenXor)
        frame.append(contentsOf: parity)

        stripeID &+= 1
        pos = 0
        lenXor = 0
        parity.removeAll(keepingCapacity: true)
        return frame
    }
}

public struct WebTransportDatagramFECDecodeResult: Sendable, Equatable {
    public let data: Data?
    public let recovered: Data?
    public let recoveredPosition: UInt8?
}

public struct WebTransportDatagramFECDecoder: Sendable {
    private static let magic: UInt32 = 0x3143_4546  // "FEC1"

    private var active = false
    private var stripeID: UInt32 = 0
    private var k: UInt8 = 0
    private var received: [Data?] = []
    private var parity: [UInt8]?
    private var parityLenXor: UInt16 = 0

    public init() {}

    public mutating func decode(_ frame: Data) -> WebTransportDatagramFECDecodeResult? {
        guard frame.count >= WebTransportDatagramFECEncoder.headerSize else { return nil }
        guard readU32LE(frame, 0) == Self.magic else { return nil }
        let sid = readU32LE(frame, 4)
        let frameK = frame[frame.startIndex + 8]
        let pos = frame[frame.startIndex + 9]
        let hdrLen = readU16LE(frame, 10)
        let body = frame.subdata(in: (frame.startIndex + 12)..<frame.endIndex)
        guard frameK > 0, frameK <= WebTransportDatagramFECEncoder.maxK, pos <= frameK else {
            return nil
        }
        if pos < frameK && body.count != Int(hdrLen) { return nil }

        if !active || stripeID != sid {
            active = true
            stripeID = sid
            k = frameK
            received = Array(repeating: nil, count: Int(frameK))
            parity = nil
            parityLenXor = 0
        }
        guard k == frameK else { return nil }

        var delivered: Data?
        if pos < k {
            received[Int(pos)] = body
            delivered = body
        } else {
            parity = Array(body)
            parityLenXor = hdrLen
        }

        if let p = parity {
            let missingIndices = received.indices.filter { received[$0] == nil }
            if missingIndices.count == 1, let miss = missingIndices.first {
                var recLen = parityLenXor
                var rec = p
                for idx in received.indices where idx != miss {
                    if let d = received[idx] {
                        recLen ^= UInt16(d.count)
                        for (i, byte) in d.enumerated() where i < rec.count {
                            rec[i] ^= byte
                        }
                    }
                }
                let finalData = Data(rec.prefix(Int(recLen)))
                received[miss] = finalData
                return WebTransportDatagramFECDecodeResult(
                    data: delivered,
                    recovered: finalData,
                    recoveredPosition: UInt8(miss)
                )
            }
        }
        return WebTransportDatagramFECDecodeResult(data: delivered, recovered: nil, recoveredPosition: nil)
    }
}

private func appendU32LE(_ data: inout Data, _ v: UInt32) {
    data.append(UInt8(v & 0xFF))
    data.append(UInt8((v >> 8) & 0xFF))
    data.append(UInt8((v >> 16) & 0xFF))
    data.append(UInt8((v >> 24) & 0xFF))
}

private func appendU16LE(_ data: inout Data, _ v: UInt16) {
    data.append(UInt8(v & 0xFF))
    data.append(UInt8((v >> 8) & 0xFF))
}

private func readU32LE(_ data: Data, _ off: Int) -> UInt32 {
    let i = data.startIndex + off
    return UInt32(data[i])
        | (UInt32(data[i + 1]) << 8)
        | (UInt32(data[i + 2]) << 16)
        | (UInt32(data[i + 3]) << 24)
}

private func readU16LE(_ data: Data, _ off: Int) -> UInt16 {
    let i = data.startIndex + off
    return UInt16(data[i]) | (UInt16(data[i + 1]) << 8)
}
