import Foundation

/// Bounded-memory chunked streaming helpers for WebTransport streams, enabling
/// transfers from a few KiB up to multi-GiB files without buffering the full
/// payload in memory.
extension WebTransportBidirectionalStream {
    public func sendChunked(
        _ data: Data,
        chunkSize: Int = 256 * 1024,
        endOfStream: Bool = true
    ) async throws {
        let step = max(1024, chunkSize)
        if data.isEmpty {
            try await send(Data(), endOfStream: endOfStream)
            return
        }
        var offset = data.startIndex
        while offset < data.endIndex {
            let end = data.index(offset, offsetBy: step, limitedBy: data.endIndex) ?? data.endIndex
            let isLast = (end == data.endIndex)
            try await send(Data(data[offset..<end]), endOfStream: isLast && endOfStream)
            offset = end
        }
    }

    public func sendFile(
        at url: URL,
        chunkSize: Int = 256 * 1024,
        endOfStream: Bool = true
    ) async throws -> UInt64 {
        let step = max(1024, chunkSize)
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        var totalSent: UInt64 = 0
        while true {
            let chunk = try handle.read(upToCount: step) ?? Data()
            if chunk.isEmpty {
                if endOfStream {
                    try await send(Data(), endOfStream: true)
                }
                break
            }
            totalSent += UInt64(chunk.count)
            try await send(chunk, endOfStream: false)
        }
        return totalSent
    }

    public func receiveAll(chunkSize: Int = 256 * 1024) async throws -> Data {
        let step = max(1024, chunkSize)
        var result = Data()
        while true {
            let chunk = try await receive(maximumBytes: step)
            if chunk.isEmpty { break }
            result.append(chunk)
        }
        return result
    }

    public func receiveToFile(at url: URL, chunkSize: Int = 256 * 1024) async throws -> UInt64 {
        let step = max(1024, chunkSize)
        FileManager.default.createFile(atPath: url.path, contents: nil)
        let handle = try FileHandle(forWritingTo: url)
        defer { try? handle.close() }
        var totalReceived: UInt64 = 0
        while true {
            let chunk = try await receive(maximumBytes: step)
            if chunk.isEmpty { break }
            try handle.write(contentsOf: chunk)
            totalReceived += UInt64(chunk.count)
        }
        return totalReceived
    }
}

extension WebTransportUnidirectionalStream {
    public func receiveAll(chunkSize: Int = 256 * 1024) async throws -> Data {
        let step = max(1024, chunkSize)
        var result = Data()
        while true {
            let chunk = try await receive(maximumBytes: step)
            if chunk.isEmpty { break }
            result.append(chunk)
        }
        return result
    }

    public func receiveToFile(at url: URL, chunkSize: Int = 256 * 1024) async throws -> UInt64 {
        let step = max(1024, chunkSize)
        FileManager.default.createFile(atPath: url.path, contents: nil)
        let handle = try FileHandle(forWritingTo: url)
        defer { try? handle.close() }
        var totalReceived: UInt64 = 0
        while true {
            let chunk = try await receive(maximumBytes: step)
            if chunk.isEmpty { break }
            try handle.write(contentsOf: chunk)
            totalReceived += UInt64(chunk.count)
        }
        return totalReceived
    }
}
