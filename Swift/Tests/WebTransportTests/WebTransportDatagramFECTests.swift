import Foundation
import Testing
@testable import WebTransport

@Suite("WebTransportDatagramFEC")
struct WebTransportDatagramFECTests {
    @Test("Recovers variable-length lost datagram with zero bit errors")
    func recoversLostDatagram() {
        var enc = WebTransportDatagramFECEncoder(k: 4)
        var dec = WebTransportDatagramFECDecoder()

        let lens = [64, 512, 1200, 333]
        let payloads: [Data] = lens.enumerated().map { idx, len in
            Data((0..<len).map { UInt8((idx * 53 + $0 * 17 + 9) & 0xFF) })
        }

        var frames: [Data] = []
        for (i, payload) in payloads.enumerated() {
            let (frame, ready) = enc.encodeData(payload)
            frames.append(frame)
            #expect(ready == (i == 3))
        }
        frames.append(enc.encodeParity())

        // Drop datagram #2 (1200 B) and verify 0-bit-error recovery
        var recovered: Data?
        var recoveredPos: UInt8?
        for (i, frame) in frames.enumerated() where i != 2 {
            let result = dec.decode(frame)
            #expect(result != nil)
            if i < 4 {
                #expect(result?.data == payloads[i])
            }
            if let r = result?.recovered {
                recovered = r
                recoveredPos = result?.recoveredPosition
            }
        }
        #expect(recoveredPos == 2)
        #expect(recovered == payloads[2])
    }
}
