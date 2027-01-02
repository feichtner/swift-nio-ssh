//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2019-2021 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import NIOCore
import NIOEmbedded
import XCTest

@testable import NIOSSH

/// The dummy delegate is used to record calls from the multiplexer to the handler.
///
/// This reduces the testing surface area somewhat, which greatly helps us to test the
/// implementation of the multiplexer and child channels.
final class DummyDelegate: SSHMultiplexerDelegate {
    var pendingChannelInitializationsCount = 0
    var canSendChannelControlMessages = true
    var mustHoldChannelMessages = false
    var afterWrite: (() -> Void)?
    var flushCount = 0
    var beforeTerminalWrite: (() -> Void)?
    var terminalWriteFailure: Error?

    func writeTerminalControl(_ message: SSHMessage) throws {
        self.beforeTerminalWrite?()
        if let error = self.terminalWriteFailure { throw error }
        self.writeFromChildChannel(message, nil)
    }

    var _channel: EmbeddedChannel = EmbeddedChannel()

    var writes: MarkedCircularBuffer<(SSHMessage, EventLoopPromise<Void>?)> = MarkedCircularBuffer(initialCapacity: 8)

    init() {
        // This has the effect of activating the channel, which we need for the other tests.
        try! self._channel.connect(to: .init(unixDomainSocketPath: "/fake")).wait()
    }

    var channel: Channel? {
        self._channel
    }

    var allocator: ByteBufferAllocator {
        self._channel.allocator
    }

    func writeFromChildChannel(_ message: SSHMessage, _ promise: EventLoopPromise<Void>?) {
        self.writes.append((message, promise))
        self.channel?.write(message, promise: promise)
        self.afterWrite?()
    }

    func flushFromChildChannel() {
        self.flushCount += 1
        self.writes.mark()
        self.channel?.flush()
    }
}

final class ErrorLoggingHandler: ChannelInboundHandler {
    typealias InboundIn = Any
    typealias InboundOut = Any

    var errors: [Error] = []

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        self.errors.append(error)
        context.fireErrorCaught(error)
    }
}

final class ErrorClosingHandler: ChannelInboundHandler {
    typealias InboundIn = Any
    typealias InboundOut = Any

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        context.close(promise: nil)
        context.fireErrorCaught(error)
    }
}

final class ReadCountingHandler: ChannelOutboundHandler {
    typealias OutboundIn = Any
    typealias OutboundOut = Any

    var readCount = 0

    func read(context: ChannelHandlerContext) {
        self.readCount += 1
        context.read()
    }
}

final class ReadRecordingHandler: ChannelInboundHandler {
    typealias InboundIn = SSHChannelData
    typealias InboundOut = SSHChannelData

    var reads: [SSHChannelData] = []

    var channel: Channel?

    func handlerAdded(context: ChannelHandlerContext) {
        self.channel = context.channel
    }

    func handlerRemoved(context: ChannelHandlerContext) {
        self.channel = nil
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        self.reads.append(self.unwrapInboundIn(data))
        context.fireChannelRead(data)
    }
}

final class ChannelInactiveRecorder: ChannelInboundHandler {
    typealias InboundIn = Any
    typealias InboundOut = Any

    var seenInactive: Bool = false

    func channelInactive(context: ChannelHandlerContext) {
        XCTAssertFalse(self.seenInactive)
        self.seenInactive = true
    }

    func handlerRemoved(context: ChannelHandlerContext) {
        XCTAssertTrue(self.seenInactive)
    }
}

final class EOFRecorder: ChannelInboundHandler {
    typealias InboundIn = Any
    typealias InboundOut = Any

    var seenEOF = false

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        XCTAssertFalse(self.seenEOF)
        context.fireChannelRead(data)
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        switch event {
        case let event as ChannelEvent where event == .inputClosed:
            XCTAssertFalse(self.seenEOF)
            self.seenEOF = true

        default:
            break
        }

        context.fireUserInboundEventTriggered(event)
    }
}

private final class AbortOnActivationHandler: ChannelInboundHandler, Sendable {
    typealias InboundIn = Any

    func channelActive(context: ChannelHandlerContext) {
        context.triggerUserOutboundEvent(SSHChannelAbortEvent(), promise: nil)
    }
}

private enum MultiplexerTestError: Error {
    case rejected
}

final class ChildChannelMultiplexerTests: XCTestCase {
    struct TestHarness {
        var delegate: DummyDelegate

        var multiplexer: SSHChannelMultiplexer

        var eventLoop: EmbeddedEventLoop {
            self.delegate._channel.embeddedEventLoop
        }

        func finish() {
            self.multiplexer.parentChannelInactive()
            self.multiplexer.parentHandlerRemoved()
            self.eventLoop.run()
        }

        var flushedMessages: [SSHMessage] {
            guard let markIndex = self.delegate.writes.markedElementIndex else {
                return []
            }

            return self.delegate.writes.prefix(through: markIndex).map { $0.0 }
        }

        /// A non-crashing way to ask for the message number.
        func flushedMessage(_ number: Int) -> SSHMessage? {
            self.flushedMessages.dropFirst(number).first
        }
    }

    private func harness(
        maximumReservations: Int = Constants.maximumChannelReservations,
        _ initializer: SSHChildChannel.Initializer? = nil
    ) -> TestHarness {
        let delegate = DummyDelegate()
        let multiplexer = SSHChannelMultiplexer(
            delegate: delegate,
            allocator: delegate.allocator,
            childChannelInitializer: initializer,
            maximumPacketSize: UInt32(Constants.defaultMaximumChannelPacketSize),
            maximumReservations: maximumReservations
        )
        return TestHarness(delegate: delegate, multiplexer: multiplexer)
    }

    private func harnessForbiddingInboundChannels() -> TestHarness {
        self.harness { channel, _ in
            XCTFail("No inbound channel creation is allowed")
            return channel.eventLoop.makeFailedFuture(MultiplexerTestError.rejected)
        }
    }

    private func openRequest(
        channelID: UInt32,
        initialWindowSize: UInt32 = 1 << 24,
        maxPacketSize: UInt32 = UInt32(Constants.defaultMaximumChannelPacketSize)
    ) -> SSHMessage {
        .channelOpen(
            .init(
                type: .session,
                senderChannel: channelID,
                initialWindowSize: initialWindowSize,
                maximumPacketSize: maxPacketSize
            )
        )
    }

    private func openConfirmation(
        originalChannelID: UInt32,
        peerChannelID: UInt32,
        initialWindowSize: UInt32 = 1 << 24,
        maxPacketSize: UInt32 = UInt32(Constants.defaultMaximumChannelPacketSize)
    ) -> SSHMessage {
        .channelOpenConfirmation(
            .init(
                recipientChannel: originalChannelID,
                senderChannel: peerChannelID,
                initialWindowSize: initialWindowSize,
                maximumPacketSize: maxPacketSize
            )
        )
    }

    private func openFailure(originalChannelID: UInt32, reasonCode: UInt32) -> SSHMessage {
        .channelOpenFailure(
            .init(recipientChannel: originalChannelID, reasonCode: reasonCode, description: "", language: "")
        )
    }

    private func data(peerChannelID: UInt32, data: ByteBuffer) -> SSHMessage {
        .channelData(.init(recipientChannel: peerChannelID, data: data))
    }

    private func close(peerChannelID: UInt32) -> SSHMessage {
        .channelClose(.init(recipientChannel: peerChannelID))
    }

    private func eof(peerChannelID: UInt32) -> SSHMessage {
        .channelEOF(.init(recipientChannel: peerChannelID))
    }

    private func windowAdjust(peerChannelID: UInt32, increment: UInt32) -> SSHMessage {
        .channelWindowAdjust(.init(recipientChannel: peerChannelID, bytesToAdd: increment))
    }

    @discardableResult
    func assertChannelOpen(_ message: SSHMessage?) -> UInt32? {
        switch message {
        case .some(.channelOpen(let message)):
            XCTAssertEqual(message.maximumPacketSize, UInt32(Constants.defaultMaximumChannelPacketSize))
            XCTAssertEqual(
                message.initialWindowSize,
                UInt32(Constants.defaultMaximumChannelPacketSize) * UInt32(Constants.channelWindowSizePacketMultiple)
            )
            return message.senderChannel

        case let fallback:
            XCTFail("Unexpected message: \(String(describing: fallback))")
            return nil
        }
    }

    @discardableResult
    func assertChannelOpenConfirmation(_ message: SSHMessage?, recipientChannel: UInt32) -> UInt32? {
        switch message {
        case .some(.channelOpenConfirmation(let message)):
            XCTAssertEqual(message.recipientChannel, recipientChannel)
            XCTAssertEqual(message.maximumPacketSize, UInt32(Constants.defaultMaximumChannelPacketSize))
            XCTAssertEqual(
                message.initialWindowSize,
                UInt32(Constants.defaultMaximumChannelPacketSize) * UInt32(Constants.channelWindowSizePacketMultiple)
            )
            return message.senderChannel

        case let fallback:
            XCTFail("Unexpected message: \(String(describing: fallback))")
            return nil
        }
    }

    func assertChannelOpenFailure(_ message: SSHMessage?, recipientChannel: UInt32) {
        switch message {
        case .some(.channelOpenFailure(let message)):
            XCTAssertEqual(message.recipientChannel, recipientChannel)
            XCTAssertEqual(message.reasonCode, 2)

        case let fallback:
            XCTFail("Unexpected message: \(String(describing: fallback))")
        }
    }

    func assertChannelClose(_ message: SSHMessage?, recipientChannel: UInt32) {
        switch message {
        case .some(.channelClose(let message)):
            XCTAssertEqual(message.recipientChannel, recipientChannel)

        case let fallback:
            XCTFail("Unexpected message: \(String(describing: fallback))")
        }
    }

    func assertChannelData(_ message: SSHMessage?, data: ByteBuffer, recipientChannel: UInt32) {
        switch message {
        case .some(.channelData(let message)):
            XCTAssertEqual(message.data, data)
            XCTAssertEqual(message.recipientChannel, recipientChannel)

        case let fallback:
            XCTFail("Unexpected message: \(String(describing: fallback))")
        }
    }

    func assertChannelExtendedData(
        _ message: SSHMessage?,
        type: SSHMessage.ChannelExtendedDataMessage.Code,
        data: ByteBuffer,
        recipientChannel: UInt32
    ) {
        switch message {
        case .some(.channelExtendedData(let message)):
            XCTAssertEqual(message.dataTypeCode, type)
            XCTAssertEqual(message.data, data)
            XCTAssertEqual(message.recipientChannel, recipientChannel)

        case let fallback:
            XCTFail("Unexpected message: \(String(describing: fallback))")
        }
    }

    func assertChannelRequest(
        _ message: SSHMessage?,
        type: SSHMessage.ChannelRequestMessage.RequestType,
        recipientChannel: UInt32,
        wantReply: Bool
    ) {
        switch message {
        case .some(.channelRequest(let message)):
            XCTAssertEqual(message.type, type)
            XCTAssertEqual(message.recipientChannel, recipientChannel)
            XCTAssertEqual(message.wantReply, wantReply)

        case let fallback:
            XCTFail("Unexpected message: \(String(describing: fallback))")
        }
    }

    func assertWindowAdjust(_ message: SSHMessage?, recipientChannel: UInt32, delta: UInt32) {
        switch message {
        case .some(.channelWindowAdjust(let message)):
            XCTAssertEqual(message.recipientChannel, recipientChannel)
            XCTAssertEqual(message.bytesToAdd, delta)

        case let fallback:
            XCTFail("Unexpected message: \(String(describing: fallback))")
        }
    }

    func assertEOF(_ message: SSHMessage?, recipientChannel: UInt32) {
        switch message {
        case .some(.channelEOF(let message)):
            XCTAssertEqual(message.recipientChannel, recipientChannel)

        case let fallback:
            XCTFail("Unexpected message: \(String(describing: fallback))")
        }
    }

    func testBasicInboundChannelCreation() throws {
        var creationCount = 0
        let harness = self.harness { channel, _ in
            creationCount += 1
            return channel.eventLoop.makeSucceededFuture(())
        }
        defer {
            harness.finish()
        }

        XCTAssertEqual(creationCount, 0)
        XCTAssertEqual(harness.flushedMessages.count, 0)

        let openRequest = self.openRequest(channelID: 1)
        XCTAssertNoThrow(try harness.multiplexer.receiveMessage(openRequest))
        XCTAssertEqual(creationCount, 1)
        XCTAssertEqual(harness.flushedMessages.count, 1)
        XCTAssertNil(harness.delegate.writes.first?.1)

        self.assertChannelOpenConfirmation(harness.flushedMessages.first, recipientChannel: 1)
    }

    func testRejectInboundChannelCreation() {
        let errorLogger = ErrorLoggingHandler()

        let harness = self.harness { channel, _ in
            channel.eventLoop.makeCompletedFuture {
                try channel.pipeline.syncOperations.addHandler(errorLogger)
                throw MultiplexerTestError.rejected
            }
        }
        defer {
            harness.finish()
        }

        XCTAssertEqual(errorLogger.errors.count, 0)
        XCTAssertEqual(harness.flushedMessages.count, 0)

        let openRequest = self.openRequest(channelID: 2)
        XCTAssertNoThrow(try harness.multiplexer.receiveMessage(openRequest))
        XCTAssertEqual(errorLogger.errors.count, 1)
        XCTAssertEqual(harness.flushedMessages.count, 1)

        self.assertChannelOpenFailure(harness.flushedMessages.first, recipientChannel: 2)
        XCTAssertNil(harness.delegate.writes.first?.1)

        switch errorLogger.errors.first {
        case .some(let error as NIOSSHError):
            XCTAssertEqual(error.type, .channelSetupRejected)

        case let fallback:
            XCTFail("Unexpected error: \(String(describing: fallback))")
        }
    }

    func testOutboundChannelCreation() throws {
        let harness = self.harnessForbiddingInboundChannels()
        defer {
            harness.finish()
        }

        XCTAssertEqual(harness.flushedMessages.count, 0)

        var childChannel: Channel?
        harness.multiplexer.createChildChannel(channelType: .session) { channel, _ in
            childChannel = channel
            return channel.eventLoop.makeSucceededFuture(())
        }

        guard let channel = childChannel else {
            XCTFail("Did not create child channel")
            return
        }

        // Channel doesn't go active until we get a response.
        XCTAssertFalse(channel.isActive)
        XCTAssertTrue(channel.isWritable)
        XCTAssertEqual(harness.flushedMessages.count, 1)
        let channelID = self.assertChannelOpen(harness.flushedMessages.first)

        // Closing is delayed until we receive a response to our outbound message.
        let didClose = NIOLoopBoundBox(false, eventLoop: channel.eventLoop)
        channel.close().whenComplete { _ in didClose.value = true }
        XCTAssertFalse(didClose.value)
        XCTAssertEqual(harness.flushedMessages.count, 1)

        // Now we drop in an open confirmation. This immediately triggers a close message.
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(
                self.openConfirmation(originalChannelID: channelID!, peerChannelID: 1)
            )
        )
        XCTAssertFalse(didClose.value)
        XCTAssertEqual(harness.flushedMessages.count, 2)
        self.assertChannelClose(harness.flushedMessages.last, recipientChannel: 1)

        // We get a response
        XCTAssertNoThrow(try harness.multiplexer.receiveMessage(self.close(peerChannelID: channelID!)))

        // No longer active.
        XCTAssertTrue(didClose.value)
        XCTAssertFalse(channel.isActive)
    }

    func testBetterOutboundChannelCreation() {
        let harness = self.harnessForbiddingInboundChannels()
        defer {
            harness.finish()
        }

        XCTAssertEqual(harness.flushedMessages.count, 0)

        var childChannel: Channel?
        harness.multiplexer.createChildChannel(channelType: .session) { channel, _ in
            childChannel = channel
            return channel.eventLoop.makeSucceededFuture(())
        }

        guard let channel = childChannel else {
            XCTFail("Did not create child channel")
            return
        }

        // Channel doesn't go active until we get a response.
        XCTAssertFalse(channel.isActive)
        XCTAssertTrue(channel.isWritable)
        XCTAssertEqual(harness.flushedMessages.count, 1)
        let channelID = self.assertChannelOpen(harness.flushedMessages.first)

        // Now we drop in an open confirmation. No new messages, but the channel is open.
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(
                self.openConfirmation(originalChannelID: channelID!, peerChannelID: 1)
            )
        )
        XCTAssertTrue(channel.isActive)
        XCTAssertTrue(channel.isWritable)
        XCTAssertEqual(harness.flushedMessages.count, 1)

        // Closing will not happen straight away. We'll send a channel close message.
        let closed = NIOLoopBoundBox(false, eventLoop: channel.eventLoop)
        channel.close().whenComplete { result in
            closed.value = true

            if case .failure(let error) = result {
                XCTFail("Closing hit error: \(error)")
            }
        }
        XCTAssertFalse(closed.value)
        XCTAssertEqual(harness.flushedMessages.count, 2)
        self.assertChannelClose(harness.flushedMessages.last, recipientChannel: 1)
        XCTAssertTrue(channel.isActive)

        // But we need one back.
        XCTAssertNoThrow(try harness.multiplexer.receiveMessage(self.close(peerChannelID: channelID!)))

        // No longer active.
        XCTAssertTrue(closed.value)
        XCTAssertFalse(channel.isActive)
    }

    func testCloseBeforeActiveOnOutboundChannelWhenReceivingFailure() throws {
        let harness = self.harnessForbiddingInboundChannels()
        defer {
            harness.finish()
        }

        XCTAssertEqual(harness.flushedMessages.count, 0)

        var childChannel: Channel?
        harness.multiplexer.createChildChannel(channelType: .session) { channel, _ in
            childChannel = channel
            return channel.eventLoop.makeSucceededFuture(())
        }

        guard let channel = childChannel else {
            XCTFail("Did not create child channel")
            return
        }

        // Channel doesn't go active until we get a response.
        XCTAssertFalse(channel.isActive)
        XCTAssertTrue(channel.isWritable)
        XCTAssertEqual(harness.flushedMessages.count, 1)
        let channelID = self.assertChannelOpen(harness.flushedMessages.first)

        // Closing is delayed until we receive a response to our outbound message.
        let closeError = NIOLoopBoundBox<Error?>(nil, eventLoop: channel.eventLoop)
        channel.close().whenFailure { closeError.value = $0 }
        XCTAssertNil(closeError.value)
        XCTAssertEqual(harness.flushedMessages.count, 1)

        // Now we drop in an open failure. This does not trigger a close message.
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(self.openFailure(originalChannelID: channelID!, reasonCode: 2))
        )
        XCTAssertNotNil(closeError.value)
        XCTAssertEqual(harness.flushedMessages.count, 1)

        if let error = closeError.value {
            XCTAssertEqual((error as? NIOSSHError)?.type, .channelSetupRejected)
        }

        // No longer active.
        XCTAssertFalse(channel.isActive)
    }

    func testFailingOutboundChannelInitializerDoesNotDoIO() throws {
        let harness = self.harnessForbiddingInboundChannels()
        defer {
            harness.finish()
        }

        XCTAssertEqual(harness.flushedMessages.count, 0)

        var childChannel: Channel?
        var childPromise: EventLoopPromise<Void>?

        harness.multiplexer.createChildChannel(channelType: .session) { channel, _ in
            childChannel = channel
            childPromise = channel.eventLoop.makePromise(of: Void.self)
            return childPromise!.futureResult
        }

        guard let channel = childChannel, let promise = childPromise else {
            XCTFail("Did not create child channel")
            return
        }
        let childCloseError = NIOLoopBoundBox<Error?>(nil, eventLoop: channel.eventLoop)

        channel.closeFuture.whenFailure { error in childCloseError.value = error }

        // Channel doesn't go active yet.
        XCTAssertFalse(channel.isActive)
        XCTAssertTrue(channel.isWritable)
        XCTAssertNil(childCloseError.value)
        XCTAssertEqual(harness.flushedMessages.count, 0)

        promise.fail(MultiplexerTestError.rejected)

        // No IO!
        harness.eventLoop.run()
        XCTAssertFalse(channel.isActive)
        XCTAssertTrue(channel.isWritable)
        XCTAssertEqual(childCloseError.value as? MultiplexerTestError, .rejected)
        XCTAssertEqual(harness.flushedMessages.count, 0)
    }

    func testWritesAreQueuedUntilActivity() throws {
        let harness = self.harnessForbiddingInboundChannels()
        defer {
            harness.finish()
        }

        XCTAssertEqual(harness.flushedMessages.count, 0)

        var buffer = harness.delegate._channel.allocator.buffer(capacity: 1024)
        buffer.writeString("Hello from the unit tests!")

        harness.multiplexer.createChildChannel(channelType: .session) { channel, _ in
            let sync = channel.pipeline.syncOperations
            sync.write(NIOAny(SSHChannelData(type: .channel, data: .byteBuffer(buffer))), promise: nil)
            sync.write(NIOAny(SSHChannelData(type: .stdErr, data: .byteBuffer(buffer))), promise: nil)
            sync.flush()
            return channel.eventLoop.makeSucceededFuture(())
        }

        XCTAssertEqual(harness.flushedMessages.count, 1)
        let channelID = self.assertChannelOpen(harness.flushedMessages.first)

        // Open the channel
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(
                self.openConfirmation(originalChannelID: channelID!, peerChannelID: 1)
            )
        )

        // The writes should fire
        XCTAssertEqual(harness.flushedMessages.count, 3)
        self.assertChannelData(harness.flushedMessage(1), data: buffer, recipientChannel: 1)
        self.assertChannelExtendedData(harness.flushedMessage(2), type: .stderr, data: buffer, recipientChannel: 1)
    }

    func testUserOutboundEventsAreQueuedUntilActivity() throws {
        let harness = self.harnessForbiddingInboundChannels()
        defer {
            harness.finish()
        }

        XCTAssertEqual(harness.flushedMessages.count, 0)

        harness.multiplexer.createChildChannel(channelType: .session) { channel, _ in
            channel.triggerUserOutboundEvent(
                SSHChannelRequestEvent.EnvironmentRequest(wantReply: false, name: "HOME", value: "/usr/root"),
                promise: nil
            )
            channel.triggerUserOutboundEvent(
                SSHChannelRequestEvent.ExecRequest(command: "uname", wantReply: false),
                promise: nil
            )
            return channel.eventLoop.makeSucceededFuture(())
        }

        XCTAssertEqual(harness.flushedMessages.count, 1)
        let channelID = self.assertChannelOpen(harness.flushedMessages.first)

        // Open the channel
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(
                self.openConfirmation(originalChannelID: channelID!, peerChannelID: 1)
            )
        )

        // The user event should fire.
        XCTAssertEqual(harness.flushedMessages.count, 3)
        self.assertChannelRequest(
            harness.flushedMessage(1),
            type: .env("HOME", "/usr/root"),
            recipientChannel: 1,
            wantReply: false
        )
        self.assertChannelRequest(
            harness.flushedMessage(2),
            type: .exec("uname"),
            recipientChannel: 1,
            wantReply: false
        )
    }

    func testReadsAreDelayedUntilRead() throws {
        let harness = self.harnessForbiddingInboundChannels()
        defer {
            harness.finish()
        }

        let readRecorder = NIOLoopBound(ReadRecordingHandler(), eventLoop: harness.eventLoop)

        // We're going to deliver a series of data messages, which should not be processed until read is called.
        var buffer = harness.delegate._channel.allocator.buffer(capacity: 1024)
        buffer.writeString("Hello from the unit tests")

        // Let's create a channel.
        harness.multiplexer.createChildChannel(channelType: .session) { channel, _ in
            channel.setOption(ChannelOptions.autoRead, value: false).flatMapThrowing {
                try channel.pipeline.syncOperations.addHandler(readRecorder.value)
            }
        }

        XCTAssertEqual(harness.flushedMessages.count, 1)
        let channelID = self.assertChannelOpen(harness.flushedMessages.first)
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(
                self.openConfirmation(originalChannelID: channelID!, peerChannelID: 1)
            )
        )
        XCTAssertEqual(readRecorder.value.reads, [])

        // Now we're going to deliver some data. These should not propagate into the channel.
        for _ in 0..<5 {
            XCTAssertNoThrow(try harness.multiplexer.receiveMessage(self.data(peerChannelID: channelID!, data: buffer)))
        }

        // No I/O
        XCTAssertEqual(readRecorder.value.reads, [])
        XCTAssertEqual(harness.flushedMessages.count, 1)

        // Call read. The messages should be delivered.
        readRecorder.value.channel?.read()
        XCTAssertEqual(
            readRecorder.value.reads,
            Array(repeating: .init(type: .channel, data: .byteBuffer(buffer)), count: 5)
        )
        XCTAssertEqual(harness.flushedMessages.count, 1)

        // Issue another read call. Nothing happens.
        readRecorder.value.channel?.read()
        readRecorder.value.channel?.read()
        readRecorder.value.channel?.read()
        XCTAssertEqual(
            readRecorder.value.reads,
            Array(repeating: .init(type: .channel, data: .byteBuffer(buffer)), count: 5)
        )
        XCTAssertEqual(harness.flushedMessages.count, 1)

        // Delivering two new messages causes one read.
        for _ in 0..<2 {
            XCTAssertNoThrow(try harness.multiplexer.receiveMessage(self.data(peerChannelID: channelID!, data: buffer)))
            harness.multiplexer.parentChannelReadComplete()
        }
        XCTAssertEqual(
            readRecorder.value.reads,
            Array(repeating: .init(type: .channel, data: .byteBuffer(buffer)), count: 6)
        )
        XCTAssertEqual(harness.flushedMessages.count, 1)

        // And get it all through now.
        readRecorder.value.channel?.read()
        XCTAssertEqual(
            readRecorder.value.reads,
            Array(repeating: .init(type: .channel, data: .byteBuffer(buffer)), count: 7)
        )
        XCTAssertEqual(harness.flushedMessages.count, 1)
    }

    func testParentChannelInactiveDisablesChildChannels() {
        var childChannels: [Channel] = []
        let harness = self.harness { channel, _ in
            childChannels.append(channel)
            return channel.eventLoop.makeCompletedFuture {
                try channel.pipeline.syncOperations.addHandler(ChannelInactiveRecorder())
            }
        }
        defer {
            harness.finish()
        }

        XCTAssertEqual(childChannels.count, 0)
        XCTAssertEqual(harness.flushedMessages.count, 0)

        // Create a few child channels.
        for channelID in 1...5 {
            let openRequest = self.openRequest(channelID: UInt32(channelID))
            XCTAssertNoThrow(try harness.multiplexer.receiveMessage(openRequest))
            XCTAssertEqual(childChannels.count, channelID)
            XCTAssertEqual(harness.flushedMessages.count, channelID)
        }

        XCTAssertEqual(harness.flushedMessages.count, 5)

        XCTAssertTrue(childChannels.allSatisfy { $0.isActive })

        // Claim the parent has gone inactive. All should go inactive.
        harness.multiplexer.parentChannelInactive()

        // They send no messages.
        XCTAssertTrue(childChannels.allSatisfy { !$0.isActive })
        XCTAssertEqual(harness.flushedMessages.count, 5)
    }

    func testClosingClosedChannelsDoesntHurt() throws {
        var childChannels: [Channel] = []
        let harness = self.harness { channel, _ in
            childChannels.append(channel)
            return channel.eventLoop.makeCompletedFuture {
                try channel.pipeline.syncOperations.addHandler(ChannelInactiveRecorder())
            }
        }
        defer {
            harness.finish()
        }

        XCTAssertEqual(childChannels.count, 0)
        XCTAssertEqual(harness.flushedMessages.count, 0)

        // Create a few child channels, and close them immediately.
        for channelID in 1...5 {
            let openRequest = self.openRequest(channelID: UInt32(channelID))
            XCTAssertNoThrow(try harness.multiplexer.receiveMessage(openRequest))
            XCTAssertEqual(childChannels.count, channelID)
            XCTAssertEqual(harness.flushedMessages.count, channelID)

            let peerChannelID = self.assertChannelOpenConfirmation(
                harness.flushedMessages.last,
                recipientChannel: UInt32(channelID)
            )
            let close = self.close(peerChannelID: peerChannelID!)
            XCTAssertNoThrow(try harness.multiplexer.receiveMessage(close))
        }

        XCTAssertEqual(harness.flushedMessages.count, 5)

        // All channels are already inactive, but still have their inactive recorder (and so have not seen an event loop tick).
        XCTAssertTrue(childChannels.allSatisfy { !$0.isActive })
        XCTAssertTrue(
            childChannels.allSatisfy {
                (try? $0.pipeline.syncOperations.handler(type: ChannelInactiveRecorder.self)) != nil
            }
        )

        // Claim the parent has gone inactive. All should go inactive.
        harness.multiplexer.parentChannelInactive()

        // Now run the loop, confirm they're gone.
        harness.eventLoop.run()
        XCTAssertTrue(childChannels.allSatisfy { !$0.isActive })
        XCTAssertTrue(
            childChannels.allSatisfy {
                (try? $0.pipeline.syncOperations.handler(type: ChannelInactiveRecorder.self)) == nil
            }
        )

        // And they didn't say anything.
        XCTAssertEqual(harness.flushedMessages.count, 5)
    }

    func testMultiplexerDropsWritesAfterItLosesTheHandler() throws {
        let harness = self.harnessForbiddingInboundChannels()
        defer {
            harness.finish()
        }

        var childChannel: Channel?
        harness.multiplexer.createChildChannel(channelType: .session) { channel, _ in
            childChannel = channel
            return channel.eventLoop.makeSucceededFuture(())
        }

        guard let channel = childChannel else {
            XCTFail("Did not create child channel")
            return
        }

        // Activate the channel.
        XCTAssertEqual(harness.flushedMessages.count, 1)
        let channelID = self.assertChannelOpen(harness.flushedMessages.first)
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(
                self.openConfirmation(originalChannelID: channelID!, peerChannelID: 1)
            )
        )
        XCTAssertEqual(harness.flushedMessages.count, 1)

        // Tell the multiplexer the handler went away.
        harness.multiplexer.parentHandlerRemoved()

        // Issue a write to the child.
        var bytes = channel.allocator.buffer(capacity: 1024)
        bytes.writeString("Hello from the unit tests")
        XCTAssertThrowsError(try channel.writeAndFlush(SSHChannelData(type: .channel, data: .byteBuffer(bytes))).wait())
        { error in
            XCTAssertEqual(error as? ChannelError, .ioOnClosedChannel)
        }

        XCTAssertEqual(harness.flushedMessages.count, 1)
    }

    func testMultiplexerRejectsInboundMessagesForUnknownChannels() throws {
        let harness = self.harnessForbiddingInboundChannels()
        defer {
            harness.finish()
        }

        harness.multiplexer.createChildChannel(channelType: .session) { channel, _ in
            channel.eventLoop.makeSucceededFuture(())
        }

        // Activate the channel.
        XCTAssertEqual(harness.flushedMessages.count, 1)
        let channelID = self.assertChannelOpen(harness.flushedMessages.first)
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(
                self.openConfirmation(originalChannelID: channelID!, peerChannelID: 1)
            )
        )
        XCTAssertEqual(harness.flushedMessages.count, 1)

        // Try to send a message to the next channel ID. This will be rejected.
        XCTAssertThrowsError(
            try harness.multiplexer.receiveMessage(
                self.openConfirmation(originalChannelID: channelID! &+ 1, peerChannelID: 2)
            )
        ) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .some(.protocolViolation))
        }

        // Close the channel.
        XCTAssertNoThrow(try harness.multiplexer.receiveMessage(self.close(peerChannelID: channelID!)))
        harness.eventLoop.run()

        // Sending a message to that channel is also rejected.
        XCTAssertThrowsError(
            try harness.multiplexer.receiveMessage(
                self.openConfirmation(originalChannelID: channelID!, peerChannelID: 1)
            )
        ) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .some(.protocolViolation))
        }
    }

    func testCannotOpenNewChannelAfterDroppingDelegate() throws {
        let harness = self.harnessForbiddingInboundChannels()
        harness.finish()

        let promise = harness.eventLoop.makePromise(of: Channel.self)
        harness.multiplexer.createChildChannel(promise, channelType: .session, nil)

        XCTAssertThrowsError(try promise.futureResult.wait()) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .some(.protocolViolation))
        }
    }

    func testEOFIsReceivedInOrder() throws {
        let harness = self.harnessForbiddingInboundChannels()
        defer {
            harness.finish()
        }

        let readRecorder = NIOLoopBound(ReadRecordingHandler(), eventLoop: harness.eventLoop)
        let eofRecorder = NIOLoopBound(EOFRecorder(), eventLoop: harness.eventLoop)

        // We're going to deliver a series of data messages, which should not be processed until read is called.
        var buffer = harness.delegate._channel.allocator.buffer(capacity: 1024)
        buffer.writeString("Hello from the unit tests")

        // Let's create a channel.
        harness.multiplexer.createChildChannel(channelType: .session) { channel, _ in
            channel.eventLoop.makeCompletedFuture {
                // SSH child channel supports sync options so '!' is okay.
                try channel.syncOptions!.setOption(.autoRead, value: false)
                try channel.syncOptions!.setOption(.allowRemoteHalfClosure, value: true)
                try channel.pipeline.syncOperations.addHandler(readRecorder.value)
                try channel.pipeline.syncOperations.addHandler(eofRecorder.value)
            }
        }

        XCTAssertEqual(harness.flushedMessages.count, 1)
        let channelID = self.assertChannelOpen(harness.flushedMessages.first)
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(
                self.openConfirmation(originalChannelID: channelID!, peerChannelID: 1)
            )
        )
        XCTAssertEqual(readRecorder.value.reads, [])

        // Now we're going to deliver some data. These should not propagate into the channel.
        for _ in 0..<5 {
            XCTAssertNoThrow(try harness.multiplexer.receiveMessage(self.data(peerChannelID: channelID!, data: buffer)))
        }

        // And we're going to deliver an EOF message as well. We require that this not be re-ordered with the reads.
        XCTAssertNoThrow(try harness.multiplexer.receiveMessage(self.eof(peerChannelID: channelID!)))
        XCTAssertFalse(eofRecorder.value.seenEOF)

        // Issue a read. Everything fires through.
        readRecorder.value.channel?.read()
        XCTAssertEqual(
            readRecorder.value.reads,
            Array(repeating: .init(type: .channel, data: .byteBuffer(buffer)), count: 5)
        )
        XCTAssertEqual(harness.flushedMessages.count, 1)
        XCTAssertTrue(eofRecorder.value.seenEOF)
    }

    func testEOFIsSentInOrder() throws {
        let harness = self.harnessForbiddingInboundChannels()
        defer {
            harness.finish()
        }

        let inactiveRecorder = NIOLoopBound(ChannelInactiveRecorder(), eventLoop: harness.eventLoop)

        var childChannel: Channel?
        harness.multiplexer.createChildChannel(channelType: .session) { channel, _ in
            childChannel = channel
            return channel.eventLoop.makeCompletedFuture {
                try channel.pipeline.syncOperations.addHandler(inactiveRecorder.value)
            }
        }

        guard let channel = childChannel else {
            XCTFail("Did not create child channel")
            return
        }

        // Activate channel.
        let channelID = self.assertChannelOpen(harness.flushedMessages.first)
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(
                self.openConfirmation(originalChannelID: channelID!, peerChannelID: 1)
            )
        )

        // Ok, we're going to write 5 data frames. We won't flush them: doing an outbound close _is_ a flush.
        var buffer = channel.allocator.buffer(capacity: 1024)
        buffer.writeString("Hello from the unit tests!")

        for _ in 0..<5 {
            channel.pipeline.write(SSHChannelData(type: .channel, data: .byteBuffer(buffer)), promise: nil)
        }

        // Now we're going to add a final write: this will have a write promise. It should complete before
        // the close promise does.
        let finalWriteComplete = NIOLoopBoundBox(false, eventLoop: channel.eventLoop)
        let eofComplete = NIOLoopBoundBox(false, eventLoop: channel.eventLoop)

        channel.write(SSHChannelData(type: .channel, data: .byteBuffer(buffer))).whenSuccess {
            XCTAssertFalse(eofComplete.value)
            XCTAssertFalse(inactiveRecorder.value.seenInactive)
            finalWriteComplete.value = true
        }

        // Nothing has been written yet.
        XCTAssertEqual(harness.flushedMessages.count, 1)

        // Ok, send EOF.
        channel.close(mode: .output).whenSuccess {
            XCTAssertTrue(finalWriteComplete.value)
            XCTAssertFalse(inactiveRecorder.value.seenInactive)
            eofComplete.value = true
        }

        // We should have seen 7 messages.
        XCTAssertEqual(harness.flushedMessages.count, 8)
        for message in harness.flushedMessages.dropFirst().prefix(6) {
            XCTAssertEqual(SSHMessage.channelData(.init(recipientChannel: 1, data: buffer)), message)
        }
        XCTAssertEqual(SSHMessage.channelEOF(.init(recipientChannel: 1)), harness.flushedMessages.last)

        XCTAssertTrue(finalWriteComplete.value)
        XCTAssertTrue(eofComplete.value)
    }

    func testWriteAfterEOFFails() throws {
        let readRecorder = ReadRecordingHandler()
        let harness = self.harnessForbiddingInboundChannels()
        defer {
            harness.finish()
        }

        var childChannel: Channel?
        harness.multiplexer.createChildChannel(channelType: .session) { channel, _ in
            childChannel = channel
            return channel.eventLoop.makeCompletedFuture {
                try channel.pipeline.syncOperations.addHandler(readRecorder)
            }
        }

        guard let channel = childChannel else {
            XCTFail("Did not create child channel")
            return
        }

        // Activate channel.
        let channelID = self.assertChannelOpen(harness.flushedMessages.first)
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(
                self.openConfirmation(originalChannelID: channelID!, peerChannelID: 1)
            )
        )

        // Write EOF.
        XCTAssertNoThrow(try channel.close(mode: .output).wait())
        XCTAssertTrue(channel.isActive)

        // Now write some data. This fails immediately.
        XCTAssertThrowsError(
            try channel.write(
                SSHChannelData(type: .channel, data: .byteBuffer(channel.allocator.buffer(capacity: 1024)))
            ).wait()
        ) { error in
            XCTAssertEqual(error as? ChannelError, .outputClosed)
        }
    }

    func testDuplicateCloseFails() throws {
        let harness = self.harnessForbiddingInboundChannels()
        defer {
            harness.finish()
        }

        var childChannel: Channel?
        harness.multiplexer.createChildChannel(channelType: .session) { channel, _ in
            childChannel = channel
            return channel.eventLoop.makeSucceededFuture(())
        }

        guard let channel = childChannel else {
            XCTFail("Did not create child channel")
            return
        }

        // Activate channel.
        let channelID = self.assertChannelOpen(harness.flushedMessages.first)
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(
                self.openConfirmation(originalChannelID: channelID!, peerChannelID: 1)
            )
        )

        let first = NIOLoopBoundBox<Result<Void, Error>?>(nil, eventLoop: channel.eventLoop)
        let second = NIOLoopBoundBox<Result<Void, Error>?>(nil, eventLoop: channel.eventLoop)

        channel.close().whenComplete { result in first.value = result }
        channel.close().whenComplete { result in second.value = result }

        XCTAssertNil(first.value)
        XCTAssertNil(second.value)

        XCTAssertNoThrow(try harness.multiplexer.receiveMessage(self.close(peerChannelID: channelID!)))

        guard case .success = first.value, case .success = second.value else {
            XCTFail(
                "Unexpected results: first \(String(describing: first.value)) second \(String(describing: second.value))"
            )
            return
        }

        XCTAssertThrowsError(try channel.close().wait()) { error in
            XCTAssertEqual(error as? ChannelError, .alreadyClosed)
        }
    }

    func testClosingInputRejected() throws {
        let harness = self.harnessForbiddingInboundChannels()
        defer {
            harness.finish()
        }

        var childChannel: Channel?
        harness.multiplexer.createChildChannel(channelType: .session) { channel, _ in
            childChannel = channel
            return channel.eventLoop.makeSucceededFuture(())
        }

        guard let channel = childChannel else {
            XCTFail("Did not create child channel")
            return
        }

        // Activate channel.
        let channelID = self.assertChannelOpen(harness.flushedMessages.first)
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(
                self.openConfirmation(originalChannelID: channelID!, peerChannelID: 1)
            )
        )

        XCTAssertThrowsError(try channel.close(mode: .input).wait()) { error in
            XCTAssertEqual(error as? ChannelError, .operationUnsupported)
        }
    }

    func testSimpleOutboundFlowControlManagement() throws {
        let harness = self.harnessForbiddingInboundChannels()
        defer {
            harness.finish()
        }

        var childChannel: Channel?
        harness.multiplexer.createChildChannel(channelType: .session) { channel, _ in
            childChannel = channel
            return channel.eventLoop.makeSucceededFuture(())
        }

        guard let channel = childChannel else {
            XCTFail("Did not create child channel")
            return
        }

        // Activate channel. We set a 5 byte window size just to make testing easier.
        let channelID = self.assertChannelOpen(harness.flushedMessages.first)
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(
                self.openConfirmation(originalChannelID: channelID!, peerChannelID: 1, initialWindowSize: 5)
            )
        )
        XCTAssertTrue(channel.isWritable)

        var buffer = channel.allocator.buffer(capacity: 6)
        buffer.writeBytes(0..<6)

        // Ok, send 3 bytes of data. Nothing happens. However, when this completes writability will still be false.
        channel.pipeline.syncOperations.write(
            NIOAny(
                SSHChannelData(type: .channel, data: .byteBuffer(buffer.getSlice(at: buffer.readerIndex, length: 3)!))
            ),
            promise: nil
        )
        XCTAssertTrue(channel.isWritable)

        // Now write 2 bytes of stderr. This flips the writability to false.
        channel.pipeline.syncOperations.write(
            NIOAny(
                SSHChannelData(type: .channel, data: .byteBuffer(buffer.getSlice(at: buffer.readerIndex, length: 2)!))
            ),
            promise: nil
        )
        XCTAssertFalse(channel.isWritable)
        XCTAssertEqual(harness.flushedMessages.count, 1)

        // Flush the writes. This does not change writability.
        channel.flush()
        XCTAssertFalse(channel.isWritable)
        XCTAssertEqual(harness.flushedMessages.count, 3)

        // Another attempt at writing queues the write.
        channel.pipeline.syncOperations.writeAndFlush(
            NIOAny(SSHChannelData(type: .channel, data: .byteBuffer(buffer))),
            promise: nil
        )
        XCTAssertFalse(channel.isWritable)
        XCTAssertEqual(harness.flushedMessages.count, 3)

        // Receiving a window increment dequeues an appropriate amount of the write.
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(self.windowAdjust(peerChannelID: channelID!, increment: 1))
        )
        harness.multiplexer.parentChannelReadComplete()
        XCTAssertFalse(channel.isWritable)
        XCTAssertEqual(harness.flushedMessages.count, 4)
        XCTAssertEqual(
            harness.flushedMessages.last,
            .channelData(.init(recipientChannel: 1, data: buffer.getSlice(at: buffer.readerIndex, length: 1)!))
        )

        // Same dance again just to confirm it keeps happening.
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(self.windowAdjust(peerChannelID: channelID!, increment: 1))
        )
        harness.multiplexer.parentChannelReadComplete()
        XCTAssertFalse(channel.isWritable)
        XCTAssertEqual(harness.flushedMessages.count, 5)
        XCTAssertEqual(
            harness.flushedMessages.last,
            .channelData(.init(recipientChannel: 1, data: buffer.getSlice(at: buffer.readerIndex + 1, length: 1)!))
        )

        // Now we grant way more window space. The channel becomes writable.
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(self.windowAdjust(peerChannelID: channelID!, increment: 100))
        )
        harness.multiplexer.parentChannelReadComplete()
        XCTAssertTrue(channel.isWritable)
        XCTAssertEqual(harness.flushedMessages.count, 6)
        XCTAssertEqual(
            harness.flushedMessages.last,
            .channelData(
                .init(
                    recipientChannel: 1,
                    data: buffer.getSlice(at: buffer.readerIndex + 2, length: buffer.readableBytes - 2)!
                )
            )
        )
    }

    func testWeCorrectlySpotWindowSizesOfInboundChannels() throws {
        var childChannel: Channel?

        let harness = self.harness { channel, _ in
            childChannel = channel
            return channel.eventLoop.makeSucceededFuture(())
        }
        defer {
            harness.finish()
        }

        XCTAssertNoThrow(try harness.multiplexer.receiveMessage(self.openRequest(channelID: 1, initialWindowSize: 5)))

        guard let channel = childChannel else {
            XCTFail("Did not create child channel")
            return
        }

        var buffer = channel.allocator.buffer(capacity: 5)
        buffer.writeBytes(0..<5)

        // Ok, we're gonna write the first 4 bytes. The channel will stay writable.
        XCTAssertTrue(channel.isWritable)
        channel.pipeline.syncOperations.writeAndFlush(
            NIOAny(
                SSHChannelData(type: .channel, data: .byteBuffer(buffer.getSlice(at: buffer.readerIndex, length: 4)!))
            ),
            promise: nil
        )
        XCTAssertTrue(channel.isWritable)

        // The next byte makes the channel not writable.
        channel.pipeline.syncOperations.write(
            NIOAny(
                SSHChannelData(type: .channel, data: .byteBuffer(buffer.getSlice(at: buffer.readerIndex, length: 1)!))
            ),
            promise: nil
        )
        XCTAssertFalse(channel.isWritable)
    }

    func testWeRejectExcessiveWindowSizes() throws {
        var childChannel: Channel?

        let harness = self.harness { channel, _ in
            childChannel = channel
            return channel.eventLoop.makeSucceededFuture(())
        }
        defer {
            harness.finish()
        }

        XCTAssertNoThrow(try harness.multiplexer.receiveMessage(self.openRequest(channelID: 1, initialWindowSize: 5)))

        guard let channel = childChannel else {
            XCTFail("Did not create child channel")
            return
        }

        let channelID = self.assertChannelOpenConfirmation(harness.flushedMessages.first, recipientChannel: 1)
        XCTAssertTrue(channel.isActive)

        // Now we set enough to overflow the window.
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(
                self.windowAdjust(peerChannelID: channelID!, increment: UInt32.max - 4)
            )
        )

        // The channel should have been closed.
        XCTAssertFalse(channel.isActive)
        self.assertChannelClose(harness.flushedMessages.last, recipientChannel: 1)
    }

    func testWeDealWithFlowControlProperly() throws {
        let harness = self.harnessForbiddingInboundChannels()
        defer {
            harness.finish()
        }

        var childChannel: Channel?
        harness.multiplexer.createChildChannel(channelType: .session) { channel, _ in
            childChannel = channel
            return channel.setOption(ChannelOptions.autoRead, value: false)
        }

        guard let channel = childChannel else {
            XCTFail("Did not create child channel")
            return
        }

        // Activate channel.
        let channelID = self.assertChannelOpen(harness.flushedMessages.first)
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(
                self.openConfirmation(originalChannelID: channelID!, peerChannelID: 1)
            )
        )

        // The default window size is based on the `Constants`. Sadly, we need a buffer that size.
        let defaultWindowSize = UInt32(
            Constants.defaultMaximumChannelPacketSize * Constants.channelWindowSizePacketMultiple
        )
        let defaultWindowSizeHalf = defaultWindowSize / 2
        let buffer = ByteBuffer.bigBuffer

        // We're going to write one byte short.
        XCTAssertEqual(harness.flushedMessages.count, 1)
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(
                self.data(
                    peerChannelID: channelID!,
                    data: buffer.getSlice(at: buffer.readerIndex, length: Int(defaultWindowSizeHalf - 1))!
                )
            )
        )

        // Auto read is off, so nothing happens.
        XCTAssertEqual(harness.flushedMessages.count, 1)

        // Issue a read. This isn't half the buffer size, so nothing happens.
        channel.read()
        XCTAssertEqual(harness.flushedMessages.count, 1)

        // Send a 1-byte data message. Again, there's no autoread, so this does nothing.
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(
                self.data(
                    peerChannelID: channelID!,
                    data: buffer.getSlice(at: buffer.readerIndex, length: 1)!
                )
            )
        )
        XCTAssertEqual(harness.flushedMessages.count, 1)

        // Now issue a read. This triggers an outbound message.
        channel.read()
        XCTAssertEqual(harness.flushedMessages.count, 2)
        self.assertWindowAdjust(harness.flushedMessages.last, recipientChannel: 1, delta: defaultWindowSizeHalf)

        // Now issue a really big read. Again, there's no autoread, so this does nothing.
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(
                self.data(
                    peerChannelID: channelID!,
                    data: buffer.getSlice(at: buffer.readerIndex, length: Int(defaultWindowSize))!
                )
            )
        )
        XCTAssertEqual(harness.flushedMessages.count, 2)

        // Issue the read. A new outbound message with a bigger window increment.
        channel.read()
        XCTAssertEqual(harness.flushedMessages.count, 3)
        self.assertWindowAdjust(harness.flushedMessages.last, recipientChannel: 1, delta: defaultWindowSize)

        // Finally, issue an excessively large read. This should cause an error.
        XCTAssertNoThrow(try harness.multiplexer.receiveMessage(self.data(peerChannelID: channelID!, data: buffer)))
        XCTAssertEqual(harness.flushedMessages.count, 4)
        self.assertChannelClose(harness.flushedMessages.last, recipientChannel: 1)
    }

    func testWeDontResizeTheWindowOnClose() throws {
        let harness = self.harnessForbiddingInboundChannels()
        defer {
            harness.finish()
        }

        var childChannel: Channel?
        harness.multiplexer.createChildChannel(channelType: .session) { channel, _ in
            childChannel = channel
            return channel.setOption(ChannelOptions.autoRead, value: false)
        }

        guard childChannel != nil else {
            XCTFail("Did not create child channel")
            return
        }

        // Activate channel.
        let channelID = self.assertChannelOpen(harness.flushedMessages.first)
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(
                self.openConfirmation(originalChannelID: channelID!, peerChannelID: 1)
            )
        )

        // The default window size is based on Constants. Sadly, we need a buffer that size.
        let defaultWindowSize = Constants.defaultMaximumChannelPacketSize * Constants.channelWindowSizePacketMultiple
        let buffer = ByteBuffer.bigBuffer

        // We're going to write the whole window.
        XCTAssertEqual(harness.flushedMessages.count, 1)
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(
                self.data(
                    peerChannelID: channelID!,
                    data: buffer.getSlice(at: buffer.readerIndex, length: defaultWindowSize)!
                )
            )
        )

        // Auto read is off, so nothing happens.
        XCTAssertEqual(harness.flushedMessages.count, 1)

        // Now we send a close message. This is going to forcibly close the channel immediately.
        XCTAssertNoThrow(try harness.multiplexer.receiveMessage(self.close(peerChannelID: channelID!)))

        // This should trigger a close and nothing else.
        harness.multiplexer.parentChannelReadComplete()
        XCTAssertEqual(harness.flushedMessages.count, 2)
        self.assertChannelClose(harness.flushedMessages.last, recipientChannel: 1)
    }

    func testWeDontResizeTheWindowAfterLocalClosing() throws {
        let harness = self.harnessForbiddingInboundChannels()
        defer {
            harness.finish()
        }

        var childChannel: Channel?
        harness.multiplexer.createChildChannel(channelType: .session) { channel, _ in
            childChannel = channel
            return channel.setOption(ChannelOptions.autoRead, value: false)
        }

        guard let childChannel = childChannel else {
            XCTFail("Did not create child channel")
            return
        }

        // Activate channel.
        let channelID = self.assertChannelOpen(harness.flushedMessages.first)
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(
                self.openConfirmation(originalChannelID: channelID!, peerChannelID: 1)
            )
        )
        XCTAssertEqual(harness.flushedMessages.count, 1)

        // The default window size is 8 MB. Sadly, we need a buffer that size.
        let defaultWindowSize = Constants.defaultMaximumChannelPacketSize * Constants.channelWindowSizePacketMultiple
        let buffer = ByteBuffer.bigBuffer

        // We close locally the channel.
        childChannel.close(promise: nil)
        XCTAssertEqual(harness.flushedMessages.count, 2)

        // But, for some reason, we are still receiving data that requires a window adjustment.
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(
                self.data(
                    peerChannelID: channelID!,
                    data: buffer.getSlice(at: buffer.readerIndex, length: 1)!
                )
            )
        )
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(
                self.data(
                    peerChannelID: channelID!,
                    data: buffer.getSlice(at: buffer.readerIndex, length: defaultWindowSize / 2)!
                )
            )
        )

        // This should not trigger outbound messages.
        childChannel.read()
        XCTAssertEqual(harness.flushedMessages.count, 2)
    }

    func testRespectingMaxMessageSize() throws {
        let harness = self.harnessForbiddingInboundChannels()
        defer {
            harness.finish()
        }

        var childChannel: Channel?
        harness.multiplexer.createChildChannel(channelType: .session) { channel, _ in
            childChannel = channel
            return channel.eventLoop.makeSucceededFuture(())
        }

        guard let channel = childChannel else {
            XCTFail("Did not create child channel")
            return
        }

        // Activate channel. We set a 5 byte window size just to make testing easier.
        let channelID = self.assertChannelOpen(harness.flushedMessages.first)
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(
                self.openConfirmation(
                    originalChannelID: channelID!,
                    peerChannelID: 1,
                    initialWindowSize: 5,
                    maxPacketSize: 3
                )
            )
        )
        XCTAssertTrue(channel.isWritable)

        var buffer = channel.allocator.buffer(capacity: 6)
        buffer.writeBytes(0..<6)

        // Ok, send 6 bytes of data immediately. The writability is false.
        channel.pipeline.syncOperations.writeAndFlush(
            NIOAny(SSHChannelData(type: .channel, data: .byteBuffer(buffer))),
            promise: nil
        )
        XCTAssertFalse(channel.isWritable)

        // Two writes should have occurred, one of size 3 and one of size 2.
        XCTAssertEqual(harness.flushedMessages.count, 3)
        self.assertChannelData(
            harness.flushedMessage(1),
            data: buffer.getSlice(at: buffer.readerIndex, length: 3)!,
            recipientChannel: 1
        )
        self.assertChannelData(
            harness.flushedMessage(2),
            data: buffer.getSlice(at: buffer.readerIndex + 3, length: 2)!,
            recipientChannel: 1
        )

        // Flush the writes. Nothing changes
        channel.flush()
        XCTAssertFalse(channel.isWritable)
        XCTAssertEqual(harness.flushedMessages.count, 3)

        // Issue another write, now of extended data, which is also bound by this limit. Again, nothing changes.
        channel.pipeline.syncOperations.writeAndFlush(
            NIOAny(SSHChannelData(type: .stdErr, data: .byteBuffer(buffer))),
            promise: nil
        )
        XCTAssertFalse(channel.isWritable)
        XCTAssertEqual(harness.flushedMessages.count, 3)

        // Now hand back some window size. We'll say...5 bytes.
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(self.windowAdjust(peerChannelID: channelID!, increment: 5))
        )
        harness.multiplexer.parentChannelReadComplete()

        // This issues three more writes: the remaining 1 byte of regular data, 3 bytes of extra data, and 1 byte of extra data.
        XCTAssertFalse(channel.isWritable)
        XCTAssertEqual(harness.flushedMessages.count, 6)
        self.assertChannelData(
            harness.flushedMessage(3),
            data: buffer.getSlice(at: buffer.readerIndex + 5, length: 1)!,
            recipientChannel: 1
        )
        self.assertChannelExtendedData(
            harness.flushedMessage(4),
            type: .stderr,
            data: buffer.getSlice(at: buffer.readerIndex, length: 3)!,
            recipientChannel: 1
        )
        self.assertChannelExtendedData(
            harness.flushedMessage(5),
            type: .stderr,
            data: buffer.getSlice(at: buffer.readerIndex + 3, length: 1)!,
            recipientChannel: 1
        )

        // Now we hand back another 5 bytes of data, which allows everything else through.
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(self.windowAdjust(peerChannelID: channelID!, increment: 5))
        )
        harness.multiplexer.parentChannelReadComplete()
        XCTAssertTrue(channel.isWritable)
        XCTAssertEqual(harness.flushedMessages.count, 7)
        self.assertChannelExtendedData(
            harness.flushedMessage(6),
            type: .stderr,
            data: buffer.getSlice(at: buffer.readerIndex + 4, length: 2)!,
            recipientChannel: 1
        )
    }

    func testRespectingMaxMessageSizeOnOutboundChannel() throws {
        var childChannel: Channel?

        let harness = self.harness { channel, _ in
            childChannel = channel
            return channel.eventLoop.makeSucceededFuture(())
        }
        defer {
            harness.finish()
        }

        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(
                self.openRequest(channelID: 1, initialWindowSize: 5, maxPacketSize: 3)
            )
        )

        guard let channel = childChannel else {
            XCTFail("Did not create child channel")
            return
        }

        var buffer = channel.allocator.buffer(capacity: 5)
        buffer.writeBytes(0..<5)

        // Ok, we're gonna write 5 bytes. These will be split into two writes.
        channel.pipeline.syncOperations.writeAndFlush(
            NIOAny(SSHChannelData(type: .channel, data: .byteBuffer(buffer))),
            promise: nil
        )
        XCTAssertEqual(harness.flushedMessages.count, 3)
        self.assertChannelData(
            harness.flushedMessage(1),
            data: buffer.getSlice(at: buffer.readerIndex, length: 3)!,
            recipientChannel: 1
        )
        self.assertChannelData(
            harness.flushedMessage(2),
            data: buffer.getSlice(at: buffer.readerIndex + 3, length: 2)!,
            recipientChannel: 1
        )
    }

    func testPromiseCompletionDelaysUntilResponse() {
        let harness = self.harnessForbiddingInboundChannels()
        defer {
            harness.finish()
        }

        XCTAssertEqual(harness.flushedMessages.count, 0)

        let childPromiseComplete = NIOLoopBoundBox(false, eventLoop: harness.eventLoop)
        let childPromise: EventLoopPromise<Channel> = harness.eventLoop.makePromise()
        childPromise.futureResult.whenSuccess { _ in childPromiseComplete.value = true }
        harness.multiplexer.createChildChannel(childPromise, channelType: .session) { channel, _ in
            channel.eventLoop.makeSucceededFuture(())
        }

        XCTAssertFalse(childPromiseComplete.value)
        let channelID = self.assertChannelOpen(harness.flushedMessages.first)

        // Now we drop in an open confirmation. The promise completes.
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(
                self.openConfirmation(originalChannelID: channelID!, peerChannelID: 1)
            )
        )
        XCTAssertTrue(childPromiseComplete.value)
    }

    func testPromiseCompletionDelaysUntilResponseOnFailure() {
        let harness = self.harnessForbiddingInboundChannels()
        defer {
            harness.finish()
        }

        XCTAssertEqual(harness.flushedMessages.count, 0)

        let childPromiseError = NIOLoopBoundBox<Error?>(nil, eventLoop: harness.eventLoop)
        let childPromise: EventLoopPromise<Channel> = harness.eventLoop.makePromise()
        childPromise.futureResult.whenFailure { error in childPromiseError.value = error }
        harness.multiplexer.createChildChannel(childPromise, channelType: .session) { channel, _ in
            channel.eventLoop.makeSucceededFuture(())
        }

        XCTAssertNil(childPromiseError.value)
        let channelID = self.assertChannelOpen(harness.flushedMessages.first)

        // Now we drop in an open failure. The promise completes.
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(self.openFailure(originalChannelID: channelID!, reasonCode: 1))
        )
        XCTAssertEqual((childPromiseError.value as? NIOSSHError?)??.type, .channelSetupRejected)
    }

    func testTCPCloseWhileAwaitingChannelSetup() throws {
        let harness = self.harnessForbiddingInboundChannels()
        defer {
            harness.finish()
        }

        XCTAssertEqual(harness.flushedMessages.count, 0)

        let childPromiseError = NIOLoopBoundBox<Error?>(nil, eventLoop: harness.eventLoop)
        let childPromise: EventLoopPromise<Channel> = harness.eventLoop.makePromise()
        var childChannel: Channel?
        childPromise.futureResult.whenFailure { error in childPromiseError.value = error }

        harness.multiplexer.createChildChannel(childPromise, channelType: .session) { channel, _ in
            childChannel = channel
            return channel.eventLoop.makeSucceededFuture(())
        }

        guard let channel = childChannel else {
            XCTFail("Did not create channnel")
            return
        }
        XCTAssertNil(childPromiseError.value)
        XCTAssertFalse(channel.isActive)
        self.assertChannelOpen(harness.flushedMessages.first)

        // Now we drop in a TCP closure. The promise completes and the channel stays inactive, but is now closed.
        harness.multiplexer.parentChannelInactive()
        XCTAssertEqual((childPromiseError.value as? NIOSSHError?)??.type, .tcpShutdown)

        harness.eventLoop.run()
        XCTAssertThrowsError(try channel.closeFuture.wait()) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .tcpShutdown)
        }
    }

    func testTCPCloseWhileAwaitingInitializer() throws {
        let harness = self.harnessForbiddingInboundChannels()
        defer {
            harness.finish()
        }

        XCTAssertEqual(harness.flushedMessages.count, 0)
        let childPromise: EventLoopPromise<Channel> = harness.eventLoop.makePromise()
        let delayPromise = harness.eventLoop.makePromise(of: Void.self)

        let childPromiseError = NIOLoopBoundBox<Error?>(nil, eventLoop: harness.eventLoop)
        childPromise.futureResult.whenFailure { error in childPromiseError.value = error }

        harness.multiplexer.createChildChannel(childPromise, channelType: .session) { _, _ in
            delayPromise.futureResult
        }

        XCTAssertEqual(harness.flushedMessages.count, 0)

        // Now we drop in a TCP closure. The promise stays incomplete.
        harness.multiplexer.parentChannelInactive()
        harness.eventLoop.run()
        XCTAssertNil(childPromiseError.value)

        // Now complete the delay promise.
        delayPromise.succeed(())
        XCTAssertEqual((childPromiseError.value as? NIOSSHError?)??.type, .tcpShutdown)
    }

    func testErrorGracePeriod() throws {
        let harness = self.harness { channel, _ in
            channel.setOption(ChannelOptions.allowRemoteHalfClosure, value: true)
        }
        defer {
            harness.finish()
        }

        let openRequest = self.openRequest(channelID: 1)
        XCTAssertNoThrow(try harness.multiplexer.receiveMessage(openRequest))
        let channelID = self.assertChannelOpenConfirmation(harness.flushedMessages.first, recipientChannel: 1)

        // Ok, we're going to force the channel to encounter an error. We can do that by violating the state machine rules:
        // we'll send EOF twice.
        XCTAssertNoThrow(try harness.multiplexer.receiveMessage(self.eof(peerChannelID: channelID!)))
        XCTAssertNoThrow(try harness.multiplexer.receiveMessage(self.eof(peerChannelID: channelID!)))

        harness.eventLoop.run()

        // Ok, we should see one message, close.
        self.assertChannelClose(harness.flushedMessage(1), recipientChannel: 1)

        // Now, we're going to fire in another few messages. These messages are gibberish, but they'll be allowed. The child channel is
        // gone, and so it's no longer enforcing its state machine.
        XCTAssertNoThrow(try harness.multiplexer.receiveMessage(self.eof(peerChannelID: channelID!)))
        XCTAssertNoThrow(try harness.multiplexer.receiveMessage(self.eof(peerChannelID: channelID!)))
        XCTAssertNoThrow(try harness.multiplexer.receiveMessage(self.eof(peerChannelID: channelID!)))
        XCTAssertNoThrow(try harness.multiplexer.receiveMessage(self.eof(peerChannelID: channelID!)))
        XCTAssertNoThrow(try harness.multiplexer.receiveMessage(self.eof(peerChannelID: channelID!)))

        // Now we're going to send a close. This will be accepted as well.
        XCTAssertNoThrow(try harness.multiplexer.receiveMessage(self.close(peerChannelID: channelID!)))

        // But now further frames are rejected.
        XCTAssertThrowsError(try harness.multiplexer.receiveMessage(self.eof(peerChannelID: channelID!))) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }
    }

    func testLocalChildChannelsAlwaysGetTheRightChannelType() throws {
        let harness = self.harnessForbiddingInboundChannels()
        defer {
            harness.finish()
        }

        var initializedChannels = [SSHChannelType]()
        let typesFromOptions = NIOLoopBoundBox<[SSHChannelType]>([], eventLoop: harness.eventLoop)

        let channelTypes = [
            SSHChannelType.session,
            SSHChannelType.directTCPIP(
                .init(
                    targetHost: "apple.com",
                    targetPort: 443,
                    originatorAddress: try! .init(ipAddress: "127.0.0.1", port: 8765)
                )
            ),
            SSHChannelType.forwardedTCPIP(
                .init(
                    listeningHost: "localhost",
                    listeningPort: 80,
                    originatorAddress: try! .init(ipAddress: "fe80::1", port: 70)
                )
            ),
        ]

        for channelType in channelTypes {
            harness.multiplexer.createChildChannel(channelType: channelType) { channel, type in
                initializedChannels.append(type)

                return channel.getOption(SSHChildChannelOptions.sshChannelType).map { type in
                    typesFromOptions.value.append(type)
                }
            }
        }

        XCTAssertEqual(initializedChannels, channelTypes)
        XCTAssertEqual(typesFromOptions.value, channelTypes)
    }

    func testRemotelyCreatedChildChannelsGetTheRightChannelType() throws {
        var initializedChannels = [SSHChannelType]()
        var typesFromOptions = [SSHChannelType]()

        let harness = self.harness { channel, type in
            initializedChannels.append(type)
            do {
                let type = try channel.syncOptions!.getOption(SSHChildChannelOptions.sshChannelType)
                typesFromOptions.append(type)
                return channel.eventLoop.makeSucceededVoidFuture()
            } catch {
                return channel.eventLoop.makeFailedFuture(error)
            }
        }

        let channelTypes = [
            SSHChannelType.session,
            SSHChannelType.directTCPIP(
                .init(
                    targetHost: "apple.com",
                    targetPort: 443,
                    originatorAddress: try! .init(ipAddress: "127.0.0.1", port: 8765)
                )
            ),
            SSHChannelType.forwardedTCPIP(
                .init(
                    listeningHost: "localhost",
                    listeningPort: 80,
                    originatorAddress: try! .init(ipAddress: "fe80::1", port: 70)
                )
            ),
        ]

        for (channelID, channelType) in channelTypes.enumerated() {
            let message = SSHMessage.channelOpen(
                .init(
                    type: .init(channelType),
                    senderChannel: UInt32(channelID),
                    initialWindowSize: 1 << 24,
                    maximumPacketSize: 1 << 24
                )
            )
            XCTAssertNoThrow(try harness.multiplexer.receiveMessage(message))
        }

        XCTAssertEqual(initializedChannels, channelTypes)
    }

    func testAutoReadOnChildChannel() throws {
        let readCounter = ReadCountingHandler()

        let harness = self.harness { channel, _ in
            channel.eventLoop.makeCompletedFuture {
                try channel.pipeline.syncOperations.addHandler(readCounter)
            }
        }
        defer {
            harness.finish()
        }

        XCTAssertNoThrow(try harness.multiplexer.receiveMessage(self.openRequest(channelID: 1)))
        let channelID = self.assertChannelOpenConfirmation(harness.flushedMessages.first, recipientChannel: 1)
        XCTAssertEqual(readCounter.readCount, 1)

        // Now we're going to deliver some data. These should not propagate into the channel until channelReadComplete.
        var buffer = ByteBufferAllocator().buffer(capacity: 1024)
        buffer.writeString("hello, world!")

        for _ in 0..<5 {
            XCTAssertNoThrow(try harness.multiplexer.receiveMessage(self.data(peerChannelID: channelID!, data: buffer)))
        }
        XCTAssertEqual(readCounter.readCount, 1)

        harness.multiplexer.parentChannelReadComplete()
        XCTAssertEqual(readCounter.readCount, 2)

        // If no reads were delivered, further channel read completes do not trigger read() calls.
        harness.multiplexer.parentChannelReadComplete()
        XCTAssertEqual(readCounter.readCount, 2)
    }

    func testTCPCloseBeforeInitializer() throws {
        let harness = self.harnessForbiddingInboundChannels()
        defer {
            harness.finish()
        }

        let childPromise: EventLoopPromise<Channel> = harness.eventLoop.makePromise()

        let childPromiseError = NIOLoopBoundBox<Error?>(nil, eventLoop: harness.eventLoop)
        childPromise.futureResult.whenFailure { error in childPromiseError.value = error }

        // TCP Close
        harness.multiplexer.parentChannelInactive()
        harness.multiplexer.createChildChannel(childPromise, channelType: .session) { channel, _ in
            channel.eventLoop.makeSucceededFuture(())
        }
        harness.eventLoop.run()

        XCTAssertEqual(harness.flushedMessages.count, 0)
        XCTAssertEqual((childPromiseError.value as? NIOSSHError?)??.type, .tcpShutdown)
    }

    func testEOFQueuesWithReads() throws {
        let eofHandler = EOFRecorder()
        let readRecorder = ReadRecordingHandler()

        let harness = self.harness { channel, _ in
            channel.eventLoop.makeCompletedFuture {
                let options = channel.syncOptions!
                try options.setOption(.autoRead, value: true)
                try options.setOption(.allowRemoteHalfClosure, value: true)
                let sync = channel.pipeline.syncOperations
                try sync.addHandler(readRecorder)
                try sync.addHandler(eofHandler)
            }
        }
        defer {
            harness.finish()
        }

        XCTAssertNoThrow(try harness.multiplexer.receiveMessage(self.openRequest(channelID: 1)))
        let channelID = self.assertChannelOpenConfirmation(harness.flushedMessages.first, recipientChannel: 1)
        XCTAssertEqual(readRecorder.reads.count, 0)
        XCTAssertFalse(eofHandler.seenEOF)

        // Now we're going to deliver some data, followed by EOF. We should not see either until channelReadComplete.
        var buffer = ByteBufferAllocator().buffer(capacity: 1024)
        buffer.writeString("hello, world!")

        for _ in 0..<5 {
            XCTAssertNoThrow(try harness.multiplexer.receiveMessage(self.data(peerChannelID: channelID!, data: buffer)))
        }
        XCTAssertNoThrow(try harness.multiplexer.receiveMessage(self.eof(peerChannelID: channelID!)))
        XCTAssertEqual(readRecorder.reads.count, 0)
        XCTAssertFalse(eofHandler.seenEOF)

        harness.multiplexer.parentChannelReadComplete()
        XCTAssertEqual(readRecorder.reads.count, 5)
        XCTAssertTrue(eofHandler.seenEOF)
    }

    func testNoDataLossOnChannelClose() throws {
        let eofHandler = EOFRecorder()
        let readRecorder = ReadRecordingHandler()

        let harness = self.harness { channel, _ in
            channel.eventLoop.makeCompletedFuture {
                let options = channel.syncOptions!
                try options.setOption(.autoRead, value: true)
                try options.setOption(.allowRemoteHalfClosure, value: true)
                let sync = channel.pipeline.syncOperations
                try sync.addHandler(readRecorder)
                try sync.addHandler(eofHandler)
            }
        }
        defer {
            harness.finish()
        }

        XCTAssertNoThrow(try harness.multiplexer.receiveMessage(self.openRequest(channelID: 1)))
        let channelID = self.assertChannelOpenConfirmation(harness.flushedMessages.first, recipientChannel: 1)
        XCTAssertEqual(readRecorder.reads.count, 0)
        XCTAssertFalse(eofHandler.seenEOF)

        // Now we're going to deliver some data, followed by EOF. We should not see either until channelReadComplete.
        var buffer = ByteBufferAllocator().buffer(capacity: 1024)
        buffer.writeString("hello, world!")

        for _ in 0..<5 {
            XCTAssertNoThrow(try harness.multiplexer.receiveMessage(self.data(peerChannelID: channelID!, data: buffer)))
        }
        XCTAssertNoThrow(try harness.multiplexer.receiveMessage(self.eof(peerChannelID: channelID!)))
        XCTAssertEqual(readRecorder.reads.count, 0)
        XCTAssertFalse(eofHandler.seenEOF)

        // Now we'll deliver channel close. This will force the channel closed, but we _must_ not lose the data.
        XCTAssertNoThrow(try harness.multiplexer.receiveMessage(self.close(peerChannelID: channelID!)))
        XCTAssertEqual(readRecorder.reads.count, 5)
        XCTAssertTrue(eofHandler.seenEOF)
    }

    func testChildChannelSupportsSyncOptions() throws {
        var createdChannels = 0
        let harness = self.harness { channel, _ in
            createdChannels += 1

            guard let sync = channel.syncOptions else {
                XCTFail("\(channel) does not support syncOptions but should")
                return channel.eventLoop.makeSucceededFuture(())
            }

            do {
                let autoRead = try sync.getOption(ChannelOptions.autoRead)
                try sync.setOption(ChannelOptions.autoRead, value: !autoRead)
                XCTAssertNotEqual(try sync.getOption(ChannelOptions.autoRead), autoRead)
            } catch {
                XCTFail("Unable to get/set autoRead using synchronous options")
            }

            return channel.eventLoop.makeSucceededFuture(())
        }
        defer {
            harness.finish()
        }

        XCTAssertEqual(createdChannels, 0)
        XCTAssertEqual(harness.flushedMessages.count, 0)

        let openRequest = self.openRequest(channelID: 1)
        XCTAssertNoThrow(try harness.multiplexer.receiveMessage(openRequest))
        XCTAssertEqual(createdChannels, 1)
        XCTAssertEqual(harness.flushedMessages.count, 1)
        XCTAssertNil(harness.delegate.writes.first?.1)

        self.assertChannelOpenConfirmation(harness.flushedMessages.first, recipientChannel: 1)
    }

    func testChildChannelMaxMessageLengthOption() throws {
        let harness = self.harnessForbiddingInboundChannels()
        defer {
            harness.finish()
        }

        var childChannel: Channel?
        harness.multiplexer.createChildChannel(channelType: .session) { channel, _ in
            childChannel = channel
            return channel.eventLoop.makeSucceededFuture(())
        }

        guard let channel = childChannel else {
            XCTFail("Did not create child channel")
            return
        }

        // Activate channel.
        let channelID = self.assertChannelOpen(harness.flushedMessages.first)
        XCTAssertNoThrow(
            try harness.multiplexer.receiveMessage(
                self.openConfirmation(
                    originalChannelID: channelID!,
                    peerChannelID: 1,
                    initialWindowSize: 5,
                    maxPacketSize: 4247
                )
            )
        )
        XCTAssertTrue(channel.isWritable)

        XCTAssertEqual(try channel.getOption(SSHChildChannelOptions.peerMaximumMessageLength).wait(), 4247)
    }

    func testChildChannelReportsParentChannelAddresses() throws {
        let harness = self.harnessForbiddingInboundChannels()
        defer {
            harness.finish()
        }

        let localAddress = try SocketAddress(ipAddress: "127.0.0.1", port: 22)
        let remoteAddress = try SocketAddress(ipAddress: "127.0.0.2", port: 2222)
        harness.delegate._channel.localAddress = localAddress
        harness.delegate._channel.remoteAddress = remoteAddress

        var childChannel: Channel?
        harness.multiplexer.createChildChannel(channelType: .session) { channel, _ in
            childChannel = channel
            return channel.eventLoop.makeSucceededFuture(())
        }

        guard let channel = childChannel else {
            XCTFail("Did not create child channel")
            return
        }

        XCTAssertEqual(channel.localAddress, localAddress)
        XCTAssertEqual(channel.remoteAddress, remoteAddress)
        XCTAssertEqual(try channel._channelCore.localAddress0(), localAddress)
        XCTAssertEqual(try channel._channelCore.remoteAddress0(), remoteAddress)
    }
}

extension ByteBuffer {
    /// A buffer `Constants.defaultMaximumChannelPacketSize * Constants.channelWindowSizePacketMultiple + 1` bytes large.
    fileprivate static let bigBuffer: ByteBuffer = {
        let size = Constants.defaultMaximumChannelPacketSize * Constants.channelWindowSizePacketMultiple
        // The default window size is `size` bytes. Sadly, we need a buffer that size.
        // We store it in a static so that we don't have to re-create it for every test.
        return ByteBuffer(repeating: 0, count: size + 1)
    }()
}

extension ChildChannelMultiplexerTests {
    private func activeAbortTestChild(
        _ h: TestHarness,
        peerID: UInt32,
        window: UInt32 = 1 << 24
    ) throws -> (Channel, UInt32) {
        var child: Channel?
        h.multiplexer.createChildChannel(channelType: .session) { channel, _ in
            child = channel
            return channel.eventLoop.makeSucceededFuture(())
        }
        let channel = try XCTUnwrap(child)
        let id = try XCTUnwrap(self.assertChannelOpen(h.flushedMessages.last))
        try h.multiplexer.receiveMessage(
            self.openConfirmation(
                originalChannelID: id,
                peerChannelID: peerID,
                initialWindowSize: window
            )
        )
        XCTAssertTrue(channel.isActive)
        return (channel, id)
    }

    private func assertAbortTerminal(_ channel: Channel, _ h: TestHarness) {
        let result = NIOLoopBoundBox<Result<Void, Error>?>(nil, eventLoop: h.eventLoop)
        channel.triggerUserOutboundEvent(SSHChannelAbortEvent()).whenComplete { result.value = $0 }
        h.eventLoop.run()
        // Never wait() on an unresolved future: a regressed abort must fail
        // this assertion finitely, not strand the entire test runner.
        XCTAssertNotNil(result.value)
        if case .failure(let error)? = result.value {
            XCTAssertEqual((error as? NIOSSHError)?.type, .channelAborted)
        } else {
            XCTFail("Abort must report local termination")
        }
        XCTAssertFalse(channel.isActive)
    }

    private func closeCount(_ h: TestHarness, peerID: UInt32) -> Int {
        h.flushedMessages.filter {
            if case .channelClose(let m) = $0 { return m.recipientChannel == peerID }
            return false
        }.count
    }

    func testAbortTerminatesWithoutPeerCloseAndPreservesSibling() throws {
        let h = self.harnessForbiddingInboundChannels()
        defer { h.finish() }
        let (child, id) = try self.activeAbortTestChild(h, peerID: 10, window: 0)
        let (sibling, siblingID) = try self.activeAbortTestChild(h, peerID: 11)
        let recorder = NIOLoopBound(ReadRecordingHandler(), eventLoop: h.eventLoop)
        try sibling.pipeline.syncOperations.addHandler(recorder.value)
        let inactive = ChannelInactiveRecorder()
        try child.pipeline.syncOperations.addHandler(inactive)
        let write = NIOLoopBoundBox<Result<Void, Error>?>(nil, eventLoop: h.eventLoop)
        child.writeAndFlush(SSHChannelData(type: .channel, data: .byteBuffer(ByteBuffer(string: "held"))))
            .whenComplete { write.value = $0 }
        XCTAssertNil(write.value)
        self.assertAbortTerminal(child, h)
        XCTAssertTrue(inactive.seenInactive)
        XCTAssertThrowsError(try child.pipeline.syncOperations.handler(type: ChannelInactiveRecorder.self))
        if case .failure(let error)? = write.value {
            XCTAssertEqual((error as? NIOSSHError)?.type, .channelAborted)
        } else {
            XCTFail("Pending write escaped local abort")
        }
        XCTAssertEqual(self.closeCount(h, peerID: 10), 1)
        let bytes = ByteBuffer(string: "late")
        for message in [
            self.data(peerChannelID: id, data: bytes), self.eof(peerChannelID: id),
            self.windowAdjust(peerChannelID: id, increment: 1),
            .channelRequest(.init(recipientChannel: id, type: .exec("late"), wantReply: true)),
            .channelSuccess(.init(recipientChannel: id)), .channelFailure(.init(recipientChannel: id)),
        ] {
            XCTAssertNoThrow(try h.multiplexer.receiveMessage(message))
        }
        XCTAssertNoThrow(
            try h.multiplexer.receiveMessage(
                .channelExtendedData(
                    .init(
                        recipientChannel: id,
                        dataTypeCode: .stderr,
                        data: bytes
                    )
                )
            )
        )
        sibling.read()
        try h.multiplexer.receiveMessage(self.data(peerChannelID: siblingID, data: bytes))
        h.multiplexer.parentChannelReadComplete()
        XCTAssertEqual(recorder.value.reads, [.init(type: .channel, data: .byteBuffer(bytes))])
        sibling.writeAndFlush(SSHChannelData(type: .channel, data: .byteBuffer(bytes)), promise: nil)
        XCTAssertTrue(sibling.isActive)
        XCTAssertTrue(h.delegate._channel.isActive)
        let repeatedEvent = NIOLoopBoundBox<Error?>(nil, eventLoop: h.eventLoop)
        let originalTerminal = NIOLoopBoundBox<Error?>(nil, eventLoop: h.eventLoop)
        child.closeFuture.whenFailure { originalTerminal.value = $0 }
        child.triggerUserOutboundEvent(SSHChannelAbortEvent()).whenFailure { repeatedEvent.value = $0 }
        h.eventLoop.run()
        XCTAssertEqual((originalTerminal.value as? NIOSSHError)?.type, .channelAborted)
        XCTAssertEqual(repeatedEvent.value as? ChannelError, .ioOnClosedChannel)
        XCTAssertEqual(self.closeCount(h, peerID: 10), 1)
        let available = h.multiplexer.availableChannelReservations
        try h.multiplexer.receiveMessage(self.close(peerChannelID: id))
        XCTAssertEqual(h.multiplexer.availableChannelReservations, available + 1)
    }

    func testDuplicateCloseAfterAbortRefusesBeforeDeferredCleanupFinishes() throws {
        let h = self.harnessForbiddingInboundChannels()
        defer { h.finish() }
        let (child, _) = try self.activeAbortTestChild(h, peerID: 19)
        let terminal = NIOLoopBoundBox<Error?>(nil, eventLoop: h.eventLoop)
        let duplicate = NIOLoopBoundBox<Error?>(nil, eventLoop: h.eventLoop)
        child.closeFuture.whenFailure { terminal.value = $0 }
        child.triggerUserOutboundEvent(SSHChannelAbortEvent(), promise: nil)
        child.close().whenFailure { duplicate.value = $0 }
        // No event-loop tick yet: do not confuse immediate close refusal with
        // actual handler removal and terminal cleanup, which still must join.
        XCTAssertEqual(duplicate.value as? ChannelError, .alreadyClosed)
        XCTAssertNil(terminal.value)
        h.eventLoop.run()
        XCTAssertEqual((terminal.value as? NIOSSHError)?.type, .channelAborted)
        XCTAssertEqual(self.closeCount(h, peerID: 19), 1)
        XCTAssertTrue(h.delegate._channel.isActive)
    }

    func testAbortAfterOrdinaryCloseDoesNotSendDuplicateClose() throws {
        for peerFirst in [false, true] {
            let h = self.harnessForbiddingInboundChannels()
            defer { h.finish() }
            let (child, id) = try self.activeAbortTestChild(h, peerID: 20)
            if peerFirst {
                try h.multiplexer.receiveMessage(self.close(peerChannelID: id))
                // Match the real parent read cycle: flush the queued ACK
                // before the deferred handler-removal tick.
                h.multiplexer.parentChannelReadComplete()
                h.eventLoop.run()
                let original = NIOLoopBoundBox<Result<Void, Error>?>(nil, eventLoop: h.eventLoop)
                let repeatedEvent = NIOLoopBoundBox<Error?>(nil, eventLoop: h.eventLoop)
                child.closeFuture.whenComplete { original.value = $0 }
                child.triggerUserOutboundEvent(SSHChannelAbortEvent()).whenFailure { repeatedEvent.value = $0 }
                h.eventLoop.run()
                guard case .success? = original.value else { return XCTFail("Clean terminal result changed") }
                XCTAssertEqual(repeatedEvent.value as? ChannelError, .ioOnClosedChannel)
            } else {
                let close = NIOLoopBoundBox<Error?>(nil, eventLoop: h.eventLoop)
                child.close().whenFailure { close.value = $0 }
                XCTAssertNil(close.value)
                self.assertAbortTerminal(child, h)
                XCTAssertEqual((close.value as? NIOSSHError)?.type, .channelAborted)
                try h.multiplexer.receiveMessage(self.close(peerChannelID: id))
            }
            XCTAssertEqual(self.closeCount(h, peerID: 20), 1)
            XCTAssertTrue(h.delegate._channel.isActive)
        }
    }

    func testAbortBeforeInitializerCompletesRejectsLateActivationAndBufferedEvents() throws {
        for failInitializer in [false, true] {
            let h = self.harnessForbiddingInboundChannels()
            defer { h.finish() }
            let gate = h.eventLoop.makePromise(of: Void.self)
            let activated = h.eventLoop.makePromise(of: Channel.self)
            let activation = NIOLoopBoundBox<Error?>(nil, eventLoop: h.eventLoop)
            activated.futureResult.whenFailure { activation.value = $0 }
            var captured: Channel?
            h.multiplexer.createChildChannel(activated, channelType: .session) { channel, _ in
                captured = channel
                return gate.futureResult
            }
            let child = try XCTUnwrap(captured)
            let event = NIOLoopBoundBox<Error?>(nil, eventLoop: h.eventLoop)
            child.triggerUserOutboundEvent(SSHChannelRequestEvent.ExecRequest(command: "never", wantReply: true))
                .whenFailure { event.value = $0 }
            XCTAssertNil(event.value)
            self.assertAbortTerminal(child, h)
            XCTAssertEqual((activation.value as? NIOSSHError)?.type, .channelAborted)
            XCTAssertEqual((event.value as? NIOSSHError)?.type, .channelAborted)
            XCTAssertEqual(h.multiplexer.availableChannelReservations, Constants.maximumChannelReservations)
            if failInitializer { gate.fail(MultiplexerTestError.rejected) } else { gate.succeed(()) }
            h.eventLoop.run()
            XCTAssertTrue(h.flushedMessages.isEmpty)
            XCTAssertFalse(child.isActive)
            XCTAssertTrue(h.delegate._channel.isActive)
        }
    }

    func testTCPShutdownWhileInitializingPreservesOriginalInitializerFailure() throws {
        let h = self.harnessForbiddingInboundChannels()
        defer { h.finish() }
        let gate = h.eventLoop.makePromise(of: Void.self)
        let activated = h.eventLoop.makePromise(of: Channel.self)
        let activation = NIOLoopBoundBox<Error?>(nil, eventLoop: h.eventLoop)
        activated.futureResult.whenFailure { activation.value = $0 }
        h.multiplexer.createChildChannel(activated, channelType: .session) { _, _ in gate.futureResult }
        h.multiplexer.parentChannelInactive()
        h.eventLoop.run()
        XCTAssertNil(activation.value)
        gate.fail(MultiplexerTestError.rejected)
        XCTAssertEqual(activation.value as? MultiplexerTestError, .rejected)
        XCTAssertTrue(h.flushedMessages.isEmpty)
    }

    func testAbortReentrantFromActivationDoesNotPublishBufferedRequest() throws {
        let h = self.harnessForbiddingInboundChannels()
        defer { h.finish() }
        var captured: Channel?
        let activated = h.eventLoop.makePromise(of: Channel.self)
        let failure = NIOLoopBoundBox<Error?>(nil, eventLoop: h.eventLoop)
        activated.futureResult.whenFailure { failure.value = $0 }
        h.multiplexer.createChildChannel(activated, channelType: .session) { child, _ in
            captured = child
            return child.pipeline.addHandler(AbortOnActivationHandler())
        }
        let child = try XCTUnwrap(captured)
        let id = try XCTUnwrap(self.assertChannelOpen(h.flushedMessages.last))
        child.triggerUserOutboundEvent(
            SSHChannelRequestEvent.ExecRequest(command: "never", wantReply: true),
            promise: nil
        )
        try h.multiplexer.receiveMessage(self.openConfirmation(originalChannelID: id, peerChannelID: 25))
        h.eventLoop.run()
        XCTAssertEqual((failure.value as? NIOSSHError)?.type, .channelAborted)
        XCTAssertFalse(child.isActive)
        XCTAssertEqual(self.closeCount(h, peerID: 25), 1)
        XCTAssertFalse(
            h.flushedMessages.contains {
                if case .channelRequest = $0 { return true }
                return false
            }
        )
        XCTAssertTrue(h.delegate._channel.isActive)
    }

    func testAbortUnconfirmedOpenHandlesLateConfirmationOrFailureWithoutActivation() throws {
        for accepted in [false, true] {
            let h = self.harness(maximumReservations: 1)
            defer { h.finish() }
            var captured: Channel?
            h.multiplexer.createChildChannel(channelType: .session) { channel, _ in
                captured = channel
                return channel.eventLoop.makeSucceededFuture(())
            }
            let child = try XCTUnwrap(captured)
            let id = try XCTUnwrap(self.assertChannelOpen(h.flushedMessages.last))
            self.assertAbortTerminal(child, h)
            XCTAssertEqual(h.multiplexer.availableChannelReservations, 0)
            XCTAssertEqual(h.flushedMessages.count, 1)
            if accepted {
                try h.multiplexer.receiveMessage(self.openConfirmation(originalChannelID: id, peerChannelID: 30))
                XCTAssertEqual(self.closeCount(h, peerID: 30), 1)
                // Repeated/late confirmation cannot reactivate or emit another CLOSE.
                try h.multiplexer.receiveMessage(self.openConfirmation(originalChannelID: id, peerChannelID: 30))
                XCTAssertEqual(self.closeCount(h, peerID: 30), 1)
                XCTAssertEqual(h.multiplexer.availableChannelReservations, 0)
                try h.multiplexer.receiveMessage(self.close(peerChannelID: id))
            } else {
                try h.multiplexer.receiveMessage(self.openFailure(originalChannelID: id, reasonCode: 2))
            }
            XCTAssertEqual(h.multiplexer.availableChannelReservations, 1)
            XCTAssertFalse(child.isActive)
            XCTAssertTrue(h.delegate._channel.isActive)
        }
    }

    func testAbortPendingRemoteOpenRejectsItWithoutCloseOrLateConfirmation() throws {
        for failInitializer in [false, true] {
            var gate: EventLoopPromise<Void>?
            var captured: Channel?
            let h = self.harness { channel, _ in
                captured = channel
                let pending = channel.eventLoop.makePromise(of: Void.self)
                gate = pending
                return pending.futureResult
            }
            defer { h.finish() }
            try h.multiplexer.receiveMessage(self.openRequest(channelID: 40))
            let child = try XCTUnwrap(captured)
            self.assertAbortTerminal(child, h)
            XCTAssertEqual(h.flushedMessages.count, 1)
            if case .channelOpenFailure(let response)? = h.flushedMessages.first {
                XCTAssertEqual(response.recipientChannel, 40)
            } else {
                XCTFail("Remote OPEN must get OPEN_FAILURE, not CLOSE")
            }
            let pending = try XCTUnwrap(gate)
            if failInitializer { pending.fail(MultiplexerTestError.rejected) } else { pending.succeed(()) }
            h.eventLoop.run()
            XCTAssertEqual(h.flushedMessages.count, 1)
            XCTAssertEqual(h.multiplexer.availableChannelReservations, Constants.maximumChannelReservations)
        }
    }

    func testAbortLocallyRemotelyAndFullyHalfClosedChannels() throws {
        for phase in 0..<3 {
            let h = self.harnessForbiddingInboundChannels()
            defer { h.finish() }
            let (child, id) = try self.activeAbortTestChild(h, peerID: 45)
            try child.setOption(ChannelOptions.allowRemoteHalfClosure, value: true).wait()
            if phase != 1 { try child.close(mode: .output).wait() }
            if phase != 0 { try h.multiplexer.receiveMessage(self.eof(peerChannelID: id)) }
            XCTAssertTrue(child.isActive)
            self.assertAbortTerminal(child, h)
            XCTAssertEqual(self.closeCount(h, peerID: 45), 1)
            XCTAssertTrue(h.delegate._channel.isActive)
        }
    }

    func testReservationCapIncludesLiveQuarantineAndQueuedAndRejectsInboundOpen() throws {
        let h = self.harness(maximumReservations: 2)
        defer { h.finish() }
        let (live, _) = try self.activeAbortTestChild(h, peerID: 50)
        let (aborted, id) = try self.activeAbortTestChild(h, peerID: 51)
        self.assertAbortTerminal(aborted, h)
        let position = h.multiplexer.nextChannelID
        let failed = NIOLoopBoundBox<Error?>(nil, eventLoop: h.eventLoop)
        let promise = h.eventLoop.makePromise(of: Channel.self)
        promise.futureResult.whenFailure { failed.value = $0 }
        h.multiplexer.createChildChannel(promise, channelType: .session) { channel, _ in
            XCTFail("Capacity refusal must precede initializer")
            return channel.eventLoop.makeSucceededFuture(())
        }
        XCTAssertEqual((failed.value as? NIOSSHError)?.type, .channelResourceLimit)
        XCTAssertEqual(h.multiplexer.nextChannelID, position)
        try h.multiplexer.receiveMessage(self.openRequest(channelID: 99))
        if case .channelOpenFailure(let response)? = h.flushedMessages.last {
            XCTAssertEqual(response.recipientChannel, 99)
            XCTAssertEqual(response.reasonCode, 4)
        } else {
            XCTFail("Saturation must reject peer OPEN without closing parent")
        }
        try h.multiplexer.receiveMessage(self.close(peerChannelID: id))
        h.delegate.pendingChannelInitializationsCount = 1
        XCTAssertFalse(h.multiplexer.canReserveChannel)
        h.delegate.pendingChannelInitializationsCount = 0
        XCTAssertTrue(h.multiplexer.canReserveChannel)
        _ = try self.activeAbortTestChild(h, peerID: 52)
        XCTAssertTrue(live.isActive)
        XCTAssertTrue(h.delegate._channel.isActive)
    }

    func testRepeatedAbortAdmissionDoesNotGrowPermanentQuarantine() throws {
        let h = self.harness(maximumReservations: 2)
        defer { h.finish() }
        for peer in UInt32(0)..<8 {
            if peer < 2 {
                let (child, _) = try self.activeAbortTestChild(h, peerID: peer)
                self.assertAbortTerminal(child, h)
            } else {
                let failure = NIOLoopBoundBox<Error?>(nil, eventLoop: h.eventLoop)
                let promise = h.eventLoop.makePromise(of: Channel.self)
                promise.futureResult.whenFailure { failure.value = $0 }
                h.multiplexer.createChildChannel(promise, channelType: .session) { channel, _ in
                    XCTFail("Permanent quarantine must exert backpressure")
                    return channel.eventLoop.makeSucceededFuture(())
                }
                XCTAssertEqual((failure.value as? NIOSSHError)?.type, .channelResourceLimit)
            }
        }
        XCTAssertEqual(h.multiplexer.nextChannelID, 2)
        XCTAssertEqual(h.multiplexer.availableChannelReservations, 0)
        XCTAssertTrue(h.delegate._channel.isActive)
    }

    func testAllocatorWrapSkipsLiveAndQuarantinedIDs() throws {
        let h = self.harness(maximumReservations: 4)
        defer { h.finish() }
        let (live, firstID) = try self.activeAbortTestChild(h, peerID: 60)
        XCTAssertEqual(firstID, 0)
        h.multiplexer.nextChannelID = UInt32(Int32.max)
        let (aborted, lastID) = try self.activeAbortTestChild(h, peerID: 61)
        self.assertAbortTerminal(aborted, h)
        h.multiplexer.nextChannelID = UInt32(Int32.max)
        let (_, nextID) = try self.activeAbortTestChild(h, peerID: 62)
        XCTAssertEqual(lastID, UInt32(Int32.max))
        XCTAssertEqual(nextID, 1)
        XCTAssertTrue(live.isActive)
        try h.multiplexer.receiveMessage(self.close(peerChannelID: lastID))
        XCTAssertTrue(h.delegate._channel.isActive)
    }

    func testReentrantAdmissionSeesQuarantineBeforeTerminalCallbacks() throws {
        for acknowledge in [false, true] {
            let h = self.harness(maximumReservations: 1)
            defer { h.finish() }
            let (child, id) = try self.activeAbortTestChild(h, peerID: 70)
            let initialized = NIOLoopBoundBox(false, eventLoop: h.eventLoop)
            let boundHarness = NIOLoopBound(h, eventLoop: h.eventLoop)
            child.closeFuture.whenComplete { _ in
                boundHarness.value.multiplexer.createChildChannel(channelType: .session) { next, _ in
                    initialized.value = true
                    return next.eventLoop.makeSucceededFuture(())
                }
            }
            child.triggerUserOutboundEvent(SSHChannelAbortEvent(), promise: nil)
            if acknowledge { try h.multiplexer.receiveMessage(self.close(peerChannelID: id)) }
            h.eventLoop.run()
            XCTAssertEqual(initialized.value, acknowledge)
            XCTAssertTrue(h.delegate._channel.isActive)
        }
    }
}

extension ChildChannelMultiplexerTests {
    func testRekeyOwedCloseRetainsIDUntilBothWireAcceptanceAndPeerClose() throws {
        for ordinaryCloseFirst in [false, true] {
            for peerCloseFirst in [false, true] {
                let h = self.harness(maximumReservations: 1)
                defer { h.finish() }
                let (child, id) = try self.activeAbortTestChild(h, peerID: 71)
                h.delegate.canSendChannelControlMessages = false
                if ordinaryCloseFirst { child.close(promise: nil) }
                self.assertAbortTerminal(child, h)
                XCTAssertTrue(h.multiplexer.hasOwedTerminalControls)
                XCTAssertEqual(self.closeCount(h, peerID: 71), 0)
                XCTAssertEqual(h.multiplexer.availableChannelReservations, 0)
                if peerCloseFirst {
                    try h.multiplexer.receiveMessage(self.close(peerChannelID: id))
                    XCTAssertEqual(h.multiplexer.availableChannelReservations, 0)
                }
                // Force wrap onto the held ID; no replacement initializer runs.
                h.multiplexer.nextChannelID = id
                let refused = h.eventLoop.makePromise(of: Channel.self)
                let error = NIOLoopBoundBox<Error?>(nil, eventLoop: h.eventLoop)
                refused.futureResult.whenFailure { error.value = $0 }
                h.multiplexer.createChildChannel(refused, channelType: .session) { channel, _ in
                    XCTFail("Owed CLOSE lost its original reservation")
                    return channel.eventLoop.makeSucceededFuture(())
                }
                XCTAssertEqual((error.value as? NIOSSHError)?.type, .channelResourceLimit)
                h.delegate.canSendChannelControlMessages = true
                h.multiplexer.drainTerminalControls()
                h.multiplexer.drainTerminalControls()
                XCTAssertEqual(self.closeCount(h, peerID: 71), 1)
                XCTAssertFalse(h.multiplexer.hasOwedTerminalControls)
                XCTAssertEqual(h.multiplexer.availableChannelReservations, peerCloseFirst ? 1 : 0)
                if !peerCloseFirst { try h.multiplexer.receiveMessage(self.close(peerChannelID: id)) }
                XCTAssertEqual(h.multiplexer.availableChannelReservations, 1)
                XCTAssertTrue(h.delegate._channel.isActive)
            }
        }
    }

    func testRekeyLateOpenConfirmationKeepsOwedCloseUntilSerialized() throws {
        let h = self.harness(maximumReservations: 1)
        defer { h.finish() }
        var captured: Channel?
        h.multiplexer.createChildChannel(channelType: .session) { child, _ in
            captured = child
            return child.eventLoop.makeSucceededFuture(())
        }
        let child = try XCTUnwrap(captured)
        let id = try XCTUnwrap(self.assertChannelOpen(h.flushedMessages.last))
        h.delegate.canSendChannelControlMessages = false
        self.assertAbortTerminal(child, h)
        try h.multiplexer.receiveMessage(self.openConfirmation(originalChannelID: id, peerChannelID: 72))
        try h.multiplexer.receiveMessage(self.close(peerChannelID: id))
        XCTAssertEqual(self.closeCount(h, peerID: 72), 0)
        XCTAssertEqual(h.multiplexer.availableChannelReservations, 0)
        h.delegate.canSendChannelControlMessages = true
        h.multiplexer.drainTerminalControls()
        XCTAssertEqual(self.closeCount(h, peerID: 72), 1)
        XCTAssertEqual(h.multiplexer.availableChannelReservations, 1)
        XCTAssertFalse(child.isActive)
    }

    func testRekeyAdmittedOpenFailureRetainsReservationAndRejectsLateInitializer() throws {
        var captured: Channel?
        var gate: EventLoopPromise<Void>?
        let h = self.harness(maximumReservations: 1) { child, _ in
            captured = child
            let pending = child.eventLoop.makePromise(of: Void.self)
            gate = pending
            return pending.futureResult
        }
        defer { h.finish() }
        h.delegate.canSendChannelControlMessages = false
        try h.multiplexer.receiveMessage(self.openRequest(channelID: 73))
        let child = try XCTUnwrap(captured)
        self.assertAbortTerminal(child, h)
        XCTAssertTrue(h.flushedMessages.isEmpty)
        XCTAssertEqual(h.multiplexer.availableChannelReservations, 0)
        try XCTUnwrap(gate).succeed(())
        h.eventLoop.run()
        XCTAssertFalse(child.isActive)
        XCTAssertTrue(h.flushedMessages.isEmpty)
        h.delegate.canSendChannelControlMessages = true
        h.multiplexer.drainTerminalControls()
        h.multiplexer.drainTerminalControls()
        XCTAssertEqual(h.flushedMessages.count, 1)
        if case .channelOpenFailure(let reply)? = h.flushedMessages.first {
            XCTAssertEqual(reply.recipientChannel, 73)
        } else {
            XCTFail("Expected exactly the original OPEN_FAILURE")
        }
        XCTAssertEqual(h.multiplexer.availableChannelReservations, 1)
        XCTAssertTrue(h.delegate._channel.isActive)
    }

    func testRekeyOwedControlsShareTheExisting256ReservationsAndTeardownClearsThem() throws {
        let h = self.harness()
        defer { h.finish() }
        var originals: [(Channel, UInt32)] = []
        for peer in 0..<Constants.maximumChannelReservations {
            originals.append(try self.activeAbortTestChild(h, peerID: UInt32(peer)))
        }
        h.delegate.canSendChannelControlMessages = false
        for (child, _) in originals { self.assertAbortTerminal(child, h) }
        XCTAssertTrue(h.multiplexer.hasOwedTerminalControls)
        XCTAssertEqual(h.multiplexer.availableChannelReservations, 0)
        XCTAssertFalse(
            h.flushedMessages.contains {
                if case .channelClose = $0 { return true }
                return false
            }
        )
        h.delegate.canSendChannelControlMessages = true
        h.multiplexer.drainTerminalControls()
        for (peer, original) in originals.enumerated() {
            XCTAssertEqual(self.closeCount(h, peerID: UInt32(peer)), 1)
            try h.multiplexer.receiveMessage(self.close(peerChannelID: original.1))
        }
        XCTAssertEqual(h.multiplexer.availableChannelReservations, Constants.maximumChannelReservations)
        let (last, _) = try self.activeAbortTestChild(h, peerID: 500)
        h.delegate.canSendChannelControlMessages = false
        self.assertAbortTerminal(last, h)
        h.multiplexer.parentChannelInactive()
        XCTAssertFalse(h.multiplexer.hasOwedTerminalControls)
        h.delegate.canSendChannelControlMessages = true
        h.multiplexer.drainTerminalControls()
        XCTAssertEqual(self.closeCount(h, peerID: 500), 0)
        XCTAssertEqual(h.multiplexer.availableChannelReservations, Constants.maximumChannelReservations)
    }

    func testRekeyTerminalDrainReentrancyCannotDuplicateCloseOrReuseSendingID() throws {
        let h = self.harness(maximumReservations: 1)
        defer {
            h.delegate.beforeTerminalWrite = nil
            h.finish()
        }
        let (child, id) = try self.activeAbortTestChild(h, peerID: 74)
        h.delegate.canSendChannelControlMessages = false
        self.assertAbortTerminal(child, h)
        var callbacks = 0
        h.delegate.beforeTerminalWrite = {
            callbacks += 1
            do {
                try h.multiplexer.receiveMessage(self.close(peerChannelID: id))
            } catch {
                XCTFail("Reentrant peer CLOSE refused: \(error)")
            }
            h.multiplexer.drainTerminalControls()
            XCTAssertEqual(h.multiplexer.availableChannelReservations, 0)
        }
        h.delegate.canSendChannelControlMessages = true
        h.multiplexer.drainTerminalControls()
        h.multiplexer.drainTerminalControls()
        XCTAssertEqual(callbacks, 1)
        XCTAssertEqual(self.closeCount(h, peerID: 74), 1)
        XCTAssertEqual(h.multiplexer.availableChannelReservations, 1)
    }
}

extension ChildChannelMultiplexerTests {
    func testRekeyInitializerFailureRetainsItsAdmittedOpenFailureUntilSerialization() throws {
        var gate: EventLoopPromise<Void>?
        let h = self.harness(maximumReservations: 1) { child, _ in
            let pending = child.eventLoop.makePromise(of: Void.self)
            gate = pending
            return pending.futureResult
        }
        defer { h.finish() }
        h.delegate.canSendChannelControlMessages = false
        try h.multiplexer.receiveMessage(self.openRequest(channelID: 75))
        try XCTUnwrap(gate).fail(MultiplexerTestError.rejected)
        h.eventLoop.run()
        XCTAssertTrue(h.flushedMessages.isEmpty)
        XCTAssertEqual(h.multiplexer.availableChannelReservations, 0)
        h.delegate.canSendChannelControlMessages = true
        h.multiplexer.drainTerminalControls()
        XCTAssertEqual(h.flushedMessages.count, 1)
        if case .channelOpenFailure(let reply)? = h.flushedMessages.first {
            XCTAssertEqual(reply.recipientChannel, 75)
        } else {
            XCTFail("Initializer rejection lost its original protocol response")
        }
        XCTAssertEqual(h.multiplexer.availableChannelReservations, 1)
    }
}

extension ChildChannelMultiplexerTests {
    func testRekeyTerminalSerializationFailureEscalatesWithoutRetry() throws {
        let h = self.harness(maximumReservations: 1)
        defer { h.finish() }
        try h.delegate._channel.pipeline.syncOperations.addHandler(ErrorClosingHandler())
        let (child, _) = try self.activeAbortTestChild(h, peerID: 76)
        h.delegate.canSendChannelControlMessages = false
        self.assertAbortTerminal(child, h)
        // Deterministic reported serializer failure, not a real network fault.
        h.delegate.terminalWriteFailure = MultiplexerTestError.rejected
        h.delegate.canSendChannelControlMessages = true
        h.multiplexer.drainTerminalControls()
        h.eventLoop.run()
        XCTAssertFalse(h.delegate._channel.isActive)
        XCTAssertEqual(self.closeCount(h, peerID: 76), 0)
        // The real handler forwards channelInactive to the multiplexer. This
        // delegate fixture drives that same teardown boundary explicitly.
        h.multiplexer.parentChannelInactive()
        h.delegate.terminalWriteFailure = nil
        h.multiplexer.drainTerminalControls()
        XCTAssertEqual(self.closeCount(h, peerID: 76), 0)
        XCTAssertEqual(h.multiplexer.availableChannelReservations, 1)
    }
}

extension ChildChannelMultiplexerTests {
    func testEOFQueuedCloseSurvivesAbortOrProtocolErrorBeforeParentReadComplete() throws {
        for protocolError in [false, true] {
            for rekeying in [false, true] {
                for peerCloseFirst in [false, true] {
                    let h = self.harness(maximumReservations: 1)
                    defer { h.finish() }
                    let (child, id) = try self.activeAbortTestChild(h, peerID: 81)
                    try child.setOption(ChannelOptions.allowRemoteHalfClosure, value: false).wait()
                    h.delegate.canSendChannelControlMessages = !rekeying
                    let closed = NIOLoopBoundBox<Error?>(nil, eventLoop: h.eventLoop)
                    child.closeFuture.whenFailure { closed.value = $0 }
                    // EOF sets the child's sentClose, but only queues CLOSE.
                    // No parent read-completion or outbound flush occurs here.
                    try h.multiplexer.receiveMessage(self.eof(peerChannelID: id))
                    XCTAssertEqual(self.closeCount(h, peerID: 81), 0)
                    if protocolError {
                        try h.multiplexer.receiveMessage(self.eof(peerChannelID: id))
                        h.eventLoop.run()
                    } else {
                        self.assertAbortTerminal(child, h)
                    }
                    XCTAssertEqual(
                        (closed.value as? NIOSSHError)?.type,
                        protocolError ? .protocolViolation : .channelAborted
                    )
                    XCTAssertFalse(child.isActive)
                    XCTAssertEqual(h.multiplexer.availableChannelReservations, 0)
                    XCTAssertEqual(self.closeCount(h, peerID: 81), rekeying ? 0 : 1)
                    if peerCloseFirst {
                        try h.multiplexer.receiveMessage(self.close(peerChannelID: id))
                        XCTAssertEqual(h.multiplexer.availableChannelReservations, rekeying ? 0 : 1)
                    }
                    h.delegate.canSendChannelControlMessages = true
                    h.multiplexer.drainTerminalControls()
                    h.multiplexer.parentChannelReadComplete()
                    h.eventLoop.run()
                    h.multiplexer.drainTerminalControls()
                    XCTAssertEqual(self.closeCount(h, peerID: 81), 1)
                    XCTAssertEqual(h.multiplexer.availableChannelReservations, peerCloseFirst ? 1 : 0)
                    if !peerCloseFirst { try h.multiplexer.receiveMessage(self.close(peerChannelID: id)) }
                    XCTAssertEqual(h.multiplexer.availableChannelReservations, 1)
                    // The exact original ID is reusable only after our CLOSE
                    // was accepted and the peer's CLOSE was accounted for.
                    h.multiplexer.nextChannelID = id
                    h.multiplexer.createChildChannel(channelType: .session) { channel, _ in
                        channel.eventLoop.makeSucceededFuture(())
                    }
                    XCTAssertEqual(self.assertChannelOpen(h.flushedMessages.last), id)
                    XCTAssertEqual(h.multiplexer.availableChannelReservations, 0)
                    XCTAssertTrue(h.delegate._channel.isActive)
                }
            }
        }
    }
}

extension ChildChannelMultiplexerTests {
    func testCleanCloseReplySurvivesDeferredCleanupBeforeReadComplete() throws {
        for rekeying in [false, true] {
            let h = self.harness(maximumReservations: 1)
            defer { h.finish() }
            let (child, id) = try self.activeAbortTestChild(h, peerID: 82)
            let terminal = NIOLoopBoundBox<Result<Void, Error>?>(nil, eventLoop: h.eventLoop)
            child.closeFuture.whenComplete { terminal.value = $0 }
            h.delegate.canSendChannelControlMessages = !rekeying
            try h.multiplexer.receiveMessage(self.close(peerChannelID: id))
            XCTAssertEqual(self.closeCount(h, peerID: 82), 0)
            // Deliberately run cleanup BEFORE the parent's read-completion.
            h.eventLoop.run()
            guard case .success? = terminal.value else { return XCTFail("Clean close did not finish locally") }
            XCTAssertEqual(self.closeCount(h, peerID: 82), rekeying ? 0 : 1)
            XCTAssertEqual(h.multiplexer.availableChannelReservations, rekeying ? 0 : 1)
            XCTAssertEqual(h.multiplexer.hasOwedTerminalControls, rekeying)
            h.multiplexer.parentChannelReadComplete()
            h.delegate.canSendChannelControlMessages = true
            h.multiplexer.drainTerminalControls()
            h.eventLoop.run()
            XCTAssertEqual(self.closeCount(h, peerID: 82), 1)
            XCTAssertFalse(h.multiplexer.hasOwedTerminalControls)
            XCTAssertEqual(h.multiplexer.availableChannelReservations, 1)
            h.multiplexer.nextChannelID = id
            let (replacement, replacementID) = try self.activeAbortTestChild(h, peerID: 83)
            XCTAssertEqual(replacementID, id)
            XCTAssertTrue(replacement.isActive)
            XCTAssertTrue(h.delegate._channel.isActive)
        }
    }

    func testReservedTerminalCallerPromiseRefusesWithoutDroppingOwedClose() throws {
        let h = self.harness(maximumReservations: 1)
        defer { h.finish() }
        let (child, id) = try self.activeAbortTestChild(h, peerID: 84)
        h.delegate.canSendChannelControlMessages = false
        let caller = h.eventLoop.makePromise(of: Void.self)
        let outcome = NIOLoopBoundBox<Error?>(nil, eventLoop: h.eventLoop)
        caller.futureResult.whenFailure { outcome.value = $0 }
        h.multiplexer.writeFromChannel(self.close(peerChannelID: 84), caller, from: id)
        XCTAssertEqual(outcome.value as? ChannelError, .operationUnsupported)
        XCTAssertTrue(h.multiplexer.hasOwedTerminalControls)
        self.assertAbortTerminal(child, h)
        try h.multiplexer.receiveMessage(self.close(peerChannelID: id))
        XCTAssertEqual(h.multiplexer.availableChannelReservations, 0)
        h.delegate.canSendChannelControlMessages = true
        h.multiplexer.drainTerminalControls()
        XCTAssertEqual(self.closeCount(h, peerID: 84), 1)
        XCTAssertFalse(h.multiplexer.hasOwedTerminalControls)
        XCTAssertEqual(h.multiplexer.availableChannelReservations, 1)
        XCTAssertTrue(h.delegate._channel.isActive)
    }
}

extension ChildChannelMultiplexerTests {
    func testParentTeardownRefusesWritesAndDiscardsOwedControlsBeforeDeferredCleanup() throws {
        for removeHandler in [false, true] {
            let h = self.harness(maximumReservations: 1)
            defer { h.finish() }
            let (child, id) = try self.activeAbortTestChild(h, peerID: 85)
            h.delegate.canSendChannelControlMessages = false
            child.close(promise: nil)
            try h.multiplexer.receiveMessage(self.close(peerChannelID: id))
            XCTAssertTrue(h.multiplexer.hasOwedTerminalControls)
            h.multiplexer.parentChannelInactive()
            if removeHandler { h.multiplexer.parentHandlerRemoved() }
            XCTAssertFalse(h.multiplexer.hasOwedTerminalControls)
            let caller = h.eventLoop.makePromise(of: Void.self)
            let outcome = NIOLoopBoundBox<Error?>(nil, eventLoop: h.eventLoop)
            caller.futureResult.whenFailure { outcome.value = $0 }
            h.multiplexer.writeFromChannel(self.close(peerChannelID: 85), caller, from: id)
            XCTAssertEqual(outcome.value as? ChannelError, .ioOnClosedChannel)
            h.delegate.canSendChannelControlMessages = true
            h.multiplexer.drainTerminalControls()
            let terminal = NIOLoopBoundBox<Result<Void, Error>?>(nil, eventLoop: h.eventLoop)
            child.closeFuture.whenComplete { terminal.value = $0 }
            h.eventLoop.run()
            guard case .success? = terminal.value else { return XCTFail("Deferred cleanup did not join") }
            XCTAssertEqual(self.closeCount(h, peerID: 85), 0)
            XCTAssertFalse(h.multiplexer.hasOwedTerminalControls)
            XCTAssertEqual(h.multiplexer.availableChannelReservations, 1)
        }
    }
}

/// Ordered log of what a half-closing child publishes; optionally reenters on
/// `SSHChannelRemoteEOFEvent` (TERM-KITTY-S09 seam, codex-review-9 F1/F6).
private final class RemoteEOFLog: ChannelInboundHandler {
    typealias InboundIn = SSHChannelData

    var log: [String] = []
    var onRemoteEOF: ((ChannelHandlerContext) -> Void)?

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        if case .byteBuffer(let bytes) = self.unwrapInboundIn(data).data {
            self.log.append("data:" + String(buffer: bytes))
        }
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if event is SSHChannelRemoteEOFEvent {
            self.log.append("remoteEOF")
            self.onRemoteEOF?(context)
        } else if let event = event as? ChannelEvent, event == .inputClosed {
            self.log.append("inputClosed")
        }
        context.fireUserInboundEventTriggered(event)
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        self.log.append("error")
    }

    func channelInactive(context: ChannelHandlerContext) {
        self.log.append("inactive")
        context.fireChannelInactive()
    }
}

extension ChildChannelMultiplexerTests {
    /// A confirmed child that never had read demand: autoRead is off before
    /// activation, so nothing is delivered until the test calls read().
    private func zeroDemandChild(
        _ h: TestHarness,
        peerID: UInt32,
        halfClosure: Bool = true
    ) throws -> (Channel, UInt32, RemoteEOFLog) {
        let log = RemoteEOFLog()
        var child: Channel?
        h.multiplexer.createChildChannel(channelType: .session) { channel, _ in
            child = channel
            return channel.eventLoop.makeCompletedFuture {
                let options = channel.syncOptions!
                try options.setOption(.autoRead, value: false)
                try options.setOption(.allowRemoteHalfClosure, value: halfClosure)
                try channel.pipeline.syncOperations.addHandler(log)
            }
        }
        let channel = try XCTUnwrap(child)
        let id = try XCTUnwrap(self.assertChannelOpen(h.flushedMessages.last))
        try h.multiplexer.receiveMessage(self.openConfirmation(originalChannelID: id, peerChannelID: peerID))
        XCTAssertTrue(channel.isActive)
        return (channel, id, log)
    }

    /// Two data frames then EOF, with the peer withholding CLOSE.
    private func deliverDataThenEOF(_ h: TestHarness, id: UInt32) throws {
        try h.multiplexer.receiveMessage(self.data(peerChannelID: id, data: ByteBuffer(string: "a")))
        try h.multiplexer.receiveMessage(self.data(peerChannelID: id, data: ByteBuffer(string: "b")))
        try h.multiplexer.receiveMessage(self.eof(peerChannelID: id))
    }

    // A1: the event needs no read demand; the ordered tail stays queued.
    func testRemoteEOFFiresWithoutReadDemandAndPreservesOrderedTail() throws {
        let h = self.harness(maximumReservations: 1)
        defer { h.finish() }
        let (child, id, log) = try self.zeroDemandChild(h, peerID: 90)
        try self.deliverDataThenEOF(h, id: id)
        XCTAssertEqual(log.log, ["remoteEOF"])
        h.multiplexer.parentChannelReadComplete()
        XCTAssertEqual(log.log, ["remoteEOF"], "no read demand: data and inputClosed stay queued")
        XCTAssertEqual(self.closeCount(h, peerID: 90), 0)
        XCTAssertTrue(child.isActive)
        child.read()
        XCTAssertEqual(log.log, ["remoteEOF", "data:a", "data:b", "inputClosed"])
        try h.multiplexer.receiveMessage(self.close(peerChannelID: id))
        h.eventLoop.run()
        XCTAssertEqual(log.log, ["remoteEOF", "data:a", "data:b", "inputClosed", "inactive"])
        XCTAssertEqual(self.closeCount(h, peerID: 90), 1)
        XCTAssertEqual(h.multiplexer.availableChannelReservations, 1)
    }

    // A1b: the event is unconditional on the half-closure path: also with read
    // demand outstanding, and for a data-less EOF after our own output close.
    func testRemoteEOFFiresWithReadDemandAndAfterLocalOutputClose() throws {
        for localOutputClosed in [false, true] {
            let h = self.harness(maximumReservations: 1)
            defer { h.finish() }
            let (child, id, log) = try self.zeroDemandChild(h, peerID: 95)
            if localOutputClosed {
                child.close(mode: .output, promise: nil)
                let sentEOF = h.flushedMessages.filter {
                    if case .channelEOF = $0 { return true }
                    return false
                }
                XCTAssertEqual(sentEOF.count, 1)
            } else {
                child.read()
                try h.multiplexer.receiveMessage(self.data(peerChannelID: id, data: ByteBuffer(string: "a")))
            }
            try h.multiplexer.receiveMessage(self.eof(peerChannelID: id))
            XCTAssertEqual(log.log, ["remoteEOF"])
            if localOutputClosed { child.read() } else { h.multiplexer.parentChannelReadComplete() }
            let drained = localOutputClosed ? ["remoteEOF", "inputClosed"] : ["remoteEOF", "data:a", "inputClosed"]
            XCTAssertEqual(log.log, drained)
            try h.multiplexer.receiveMessage(self.close(peerChannelID: id))
            h.eventLoop.run()
            XCTAssertEqual(log.log.filter { $0 == "remoteEOF" }.count, 1)
            XCTAssertEqual(log.log.last, "inactive")
        }
    }

    // A2: a re-entrant abort sees committed state and drains data, then EOF.
    func testRemoteEOFReentrantAbortFlushesOrderedDataAndEOF() throws {
        let h = self.harness(maximumReservations: 1)
        defer { h.finish() }
        let (child, id, log) = try self.zeroDemandChild(h, peerID: 91)
        let terminal = NIOLoopBoundBox<Error?>(nil, eventLoop: h.eventLoop)
        child.closeFuture.whenFailure { terminal.value = $0 }
        log.onRemoteEOF = { $0.triggerUserOutboundEvent(SSHChannelAbortEvent(), promise: nil) }
        try self.deliverDataThenEOF(h, id: id)
        h.eventLoop.run()
        XCTAssertEqual(log.log, ["remoteEOF", "data:a", "data:b", "inputClosed", "error", "inactive"])
        XCTAssertEqual((terminal.value as? NIOSSHError)?.type, .channelAborted)
        XCTAssertFalse(child.isActive)
        XCTAssertTrue(h.delegate._channel.isActive)
        XCTAssertEqual(self.closeCount(h, peerID: 91), 1)
        XCTAssertEqual(h.multiplexer.availableChannelReservations, 0, "quarantined until the peer's CLOSE")
        try h.multiplexer.receiveMessage(self.close(peerChannelID: id))
        XCTAssertEqual(h.multiplexer.availableChannelReservations, 1)
        XCTAssertEqual(log.log.filter { $0 == "remoteEOF" || $0 == "inputClosed" }.count, 2)
    }

    // A3: re-entrant close (drains on the peer's CLOSE) and re-entrant read
    // (drains immediately), both in stream order and exactly once.
    func testRemoteEOFReentrantCloseAndRead() throws {
        for reentrantRead in [false, true] {
            let h = self.harness(maximumReservations: 1)
            defer { h.finish() }
            let (child, id, log) = try self.zeroDemandChild(h, peerID: 92)
            let closed = NIOLoopBoundBox<Bool>(false, eventLoop: h.eventLoop)
            child.closeFuture.whenSuccess { closed.value = true }
            log.onRemoteEOF = { context in
                if reentrantRead { context.read() } else { context.close(promise: nil) }
            }
            try self.deliverDataThenEOF(h, id: id)
            if reentrantRead {
                XCTAssertEqual(log.log, ["remoteEOF", "data:a", "data:b", "inputClosed"])
                XCTAssertEqual(self.closeCount(h, peerID: 92), 0)
                XCTAssertTrue(child.isActive)
            } else {
                XCTAssertEqual(log.log, ["remoteEOF"])
                XCTAssertEqual(self.closeCount(h, peerID: 92), 1)
            }
            try h.multiplexer.receiveMessage(self.close(peerChannelID: id))
            h.eventLoop.run()
            XCTAssertEqual(log.log, ["remoteEOF", "data:a", "data:b", "inputClosed", "inactive"])
            XCTAssertEqual(self.closeCount(h, peerID: 92), 1)
            XCTAssertTrue(closed.value)
            XCTAssertEqual(h.multiplexer.availableChannelReservations, 1)
        }
    }

    // A4: never fired without half-closure; a duplicate EOF is refused by the
    // state machine before a second event.
    func testRemoteEOFNonHalfClosureAndDuplicateRefusal() throws {
        do {
            let h = self.harness(maximumReservations: 1)
            defer { h.finish() }
            let (_, id, log) = try self.zeroDemandChild(h, peerID: 93, halfClosure: false)
            try self.deliverDataThenEOF(h, id: id)
            XCTAssertFalse(log.log.contains("remoteEOF"))
            h.multiplexer.parentChannelReadComplete()  // EOF only queued the promoted CLOSE.
            XCTAssertEqual(self.closeCount(h, peerID: 93), 1)
            XCTAssertFalse(log.log.contains("remoteEOF"))
        }
        do {
            let h = self.harness(maximumReservations: 1)
            defer { h.finish() }
            let (child, id, log) = try self.zeroDemandChild(h, peerID: 94)
            let terminal = NIOLoopBoundBox<Error?>(nil, eventLoop: h.eventLoop)
            child.closeFuture.whenFailure { terminal.value = $0 }
            try self.deliverDataThenEOF(h, id: id)
            try h.multiplexer.receiveMessage(self.eof(peerChannelID: id))
            h.eventLoop.run()
            XCTAssertEqual(log.log, ["remoteEOF", "data:a", "data:b", "inputClosed", "error", "inactive"])
            XCTAssertEqual((terminal.value as? NIOSSHError)?.type, .protocolViolation)
            XCTAssertFalse(child.isActive)
        }
    }
}

extension ChildChannelMultiplexerTests {
    private func setKeyExchange(_ running: Bool, _ h: TestHarness) {
        h.delegate.mustHoldChannelMessages = running
        h.delegate.canSendChannelControlMessages = !running
        if !running { h.multiplexer.drainTerminalControls() }
    }

    private func data(_ text: String, peerID: UInt32) -> SSHMessage {
        .channelData(.init(recipientChannel: peerID, data: ByteBuffer(string: text)))
    }

    private func write(_ text: String, to child: Channel) -> NIOLoopBoundBox<Result<Void, Error>?> {
        let result = NIOLoopBoundBox<Result<Void, Error>?>(nil, eventLoop: child.eventLoop)
        child.writeAndFlush(SSHChannelData(type: .channel, data: .byteBuffer(ByteBuffer(string: text))))
            .whenComplete { result.value = $0 }
        return result
    }

    func testHeldDataPrecedesTheCloseOfItsChannel() throws {
        let h = self.harness()
        defer { h.finish() }
        let (child, _) = try self.activeAbortTestChild(h, peerID: 90)
        let before = h.delegate.writes.count
        self.setKeyExchange(true, h)
        let first = self.write("first", to: child)
        let second = self.write("second", to: child)
        child.close(promise: nil)
        XCTAssertEqual(h.delegate.writes.count, before)
        XCTAssertNil(first.value)
        let flushes = h.delegate.flushCount
        h.multiplexer.drainTerminalControls()
        XCTAssertEqual(h.delegate.flushCount, flushes, "nothing was released, so nothing is flushed")
        self.setKeyExchange(false, h)
        XCTAssertEqual(
            h.flushedMessages.dropFirst(before),
            [
                self.data("first", peerID: 90), self.data("second", peerID: 90),
                .channelClose(.init(recipientChannel: 90)),
            ]
        )
        XCTAssertNoThrow(try XCTUnwrap(first.value).get())
        XCTAssertNoThrow(try XCTUnwrap(second.value).get())
    }

    func testAbortDropsHeldDataOfItsOwnChannelOnly() throws {
        let h = self.harness()
        defer { h.finish() }
        let (aborted, _) = try self.activeAbortTestChild(h, peerID: 91)
        let (sibling, _) = try self.activeAbortTestChild(h, peerID: 92)
        let before = h.delegate.writes.count
        self.setKeyExchange(true, h)
        let lost = self.write("lost", to: aborted)
        let kept = self.write("kept", to: sibling)
        self.assertAbortTerminal(aborted, h)
        XCTAssertThrowsError(try XCTUnwrap(lost.value).get()) {
            XCTAssertEqual(($0 as? NIOSSHError)?.type, .channelAborted)
        }
        XCTAssertNil(kept.value)
        self.setKeyExchange(false, h)
        XCTAssertEqual(
            h.flushedMessages.dropFirst(before),
            [self.data("kept", peerID: 92), .channelClose(.init(recipientChannel: 91))]
        )
    }

    func testAbortKeepsAHeldOpenSoItsReservationCanEnd() throws {
        let h = self.harness(maximumReservations: 1)
        defer { h.finish() }
        self.setKeyExchange(true, h)
        var captured: Channel?
        h.multiplexer.createChildChannel(channelType: .session) { child, _ in
            captured = child
            return child.eventLoop.makeSucceededFuture(())
        }
        self.assertAbortTerminal(try XCTUnwrap(captured), h)
        XCTAssertTrue(h.flushedMessages.isEmpty)
        self.setKeyExchange(false, h)
        let id = try XCTUnwrap(self.assertChannelOpen(h.flushedMessages.first))
        try h.multiplexer.receiveMessage(self.openConfirmation(originalChannelID: id, peerChannelID: 93))
        XCTAssertEqual(self.closeCount(h, peerID: 93), 1)
        try h.multiplexer.receiveMessage(self.close(peerChannelID: id))
        XCTAssertEqual(h.multiplexer.availableChannelReservations, 1)
    }

    func testAbortKeepsAHeldConfirmationBeforeTheClose() throws {
        var captured: Channel?
        let h = self.harness(maximumReservations: 1) { child, _ in
            captured = child
            return child.eventLoop.makeSucceededFuture(())
        }
        defer { h.finish() }
        self.setKeyExchange(true, h)
        try h.multiplexer.receiveMessage(self.openRequest(channelID: 98))
        self.assertAbortTerminal(try XCTUnwrap(captured), h)
        XCTAssertEqual(h.delegate.writes.count, 0)
        self.setKeyExchange(false, h)
        XCTAssertEqual(h.flushedMessages.count, 2)
        guard case .channelOpenConfirmation(let reply)? = h.flushedMessages.first else {
            return XCTFail("The peer needs the confirmation before the CLOSE")
        }
        XCTAssertEqual(reply.recipientChannel, 98)
        XCTAssertEqual(self.closeCount(h, peerID: 98), 1)
    }

    func testTheReleaseStopsWhenTheConnectionCloses() throws {
        let h = self.harness()
        defer { h.finish() }
        let (child, _) = try self.activeAbortTestChild(h, peerID: 99)
        let before = h.delegate.writes.count
        self.setKeyExchange(true, h)
        _ = self.write("1", to: child)
        let second = self.write("2", to: child)
        h.delegate.afterWrite = { [unowned multiplexer = h.multiplexer] in multiplexer.transportIsClosing() }
        self.setKeyExchange(false, h)
        XCTAssertEqual(h.flushedMessages.dropFirst(before), [self.data("1", peerID: 99)])
        XCTAssertNil(second.value)
        h.multiplexer.parentChannelInactive()
        XCTAssertThrowsError(try XCTUnwrap(second.value).get())
        XCTAssertEqual(h.delegate.writes.count, before + 1)
    }

    func testAnotherKeyExchangeStopsTheReleaseWithoutReordering() throws {
        let h = self.harness()
        defer { h.finish() }
        let (child, _) = try self.activeAbortTestChild(h, peerID: 94)
        let before = h.delegate.writes.count
        self.setKeyExchange(true, h)
        _ = self.write("1", to: child)
        _ = self.write("2", to: child)
        h.delegate.afterWrite = { [unowned delegate = h.delegate] in
            delegate.mustHoldChannelMessages = true
            delegate.canSendChannelControlMessages = false
        }
        self.setKeyExchange(false, h)
        h.delegate.afterWrite = nil
        _ = self.write("3", to: child)
        XCTAssertEqual(h.flushedMessages.dropFirst(before), [self.data("1", peerID: 94)])
        self.setKeyExchange(false, h)
        XCTAssertEqual(
            Array(h.flushedMessages.dropFirst(before)),
            ["1", "2", "3"].map { self.data($0, peerID: 94) }
        )
    }

    func testNewWritesStayBehindHeldOnesUntilTheRelease() throws {
        let h = self.harness()
        defer { h.finish() }
        let (child, _) = try self.activeAbortTestChild(h, peerID: 97)
        let before = h.delegate.writes.count
        self.setKeyExchange(true, h)
        _ = self.write("1", to: child)
        _ = self.write("2", to: child)
        // Our NEWKEYS is out, the scheduled release has not run yet.
        h.delegate.mustHoldChannelMessages = false
        h.delegate.canSendChannelControlMessages = true
        _ = self.write("3", to: child)
        XCTAssertEqual(h.delegate.writes.count, before)
        // One more write, and the CLOSE, arrive from inside the release.
        h.delegate.afterWrite = { [unowned delegate = h.delegate] in
            guard delegate.writes.count == before + 3 else { return }
            _ = self.write("4", to: child)
            child.close(promise: nil)
            XCTAssertEqual(delegate.writes.count, before + 3)
        }
        h.multiplexer.drainTerminalControls()
        h.delegate.afterWrite = nil
        XCTAssertEqual(
            Array(h.flushedMessages.dropFirst(before)),
            ["1", "2", "3", "4"].map { self.data($0, peerID: 97) } + [.channelClose(.init(recipientChannel: 97))]
        )
    }

    func testARefusedOpenIsNotSentAfterTheKeyExchange() throws {
        for aborted in [false, true] {
            let h = self.harness(maximumReservations: 1)
            defer { h.finish() }
            self.setKeyExchange(true, h)
            var captured: Channel?
            h.multiplexer.createChildChannel(channelType: .session) { child, _ in
                captured = child
                return child.eventLoop.makeSucceededFuture(())
            }
            if aborted { self.assertAbortTerminal(try XCTUnwrap(captured), h) }
            try h.multiplexer.receiveMessage(self.openFailure(originalChannelID: 0, reasonCode: 1))
            XCTAssertEqual(h.multiplexer.availableChannelReservations, 1)
            self.setKeyExchange(false, h)
            XCTAssertEqual(h.delegate.writes.count, 0)
        }
    }

    func testHeldMessagesAreBoundedAndEndTheConnection() throws {
        let h = self.harness()
        defer { h.finish() }
        let (child, _) = try self.activeAbortTestChild(h, peerID: 95)
        let chunk = ByteBuffer(repeating: 0, count: Constants.maximumHeldBytes / 2 - 128)
        let message = SSHMessage.channelData(.init(recipientChannel: 95, data: chunk))
        // Room returns after a release and after an abort.
        for abort in [false, true] {
            self.setKeyExchange(true, h)
            h.multiplexer.writeFromChannel(message, nil, from: 0)
            h.multiplexer.writeFromChannel(message, nil, from: 0)
            XCTAssertTrue(h.delegate._channel.isActive)
            if abort { self.assertAbortTerminal(child, h) } else { self.setKeyExchange(false, h) }
        }
        let before = h.delegate.writes.count
        let errors = NIOLoopBoundBox<[Error]>([], eventLoop: h.eventLoop)
        let held = h.eventLoop.makePromise(of: Void.self)
        let parent = NIOLoopBound(h.delegate._channel, eventLoop: h.eventLoop)
        held.futureResult.whenFailure {
            errors.value.append($0)
            XCTAssertFalse(parent.value.isActive, "the connection must report its end first")
        }
        h.multiplexer.writeFromChannel(message, held)
        h.multiplexer.writeFromChannel(message, nil)
        XCTAssertTrue(h.delegate._channel.isActive)
        XCTAssertEqual(errors.value.count, 0)
        let refused = h.eventLoop.makePromise(of: Void.self)
        refused.futureResult.whenFailure { errors.value.append($0) }
        h.multiplexer.writeFromChannel(.requestFailure, refused)
        XCTAssertEqual(
            errors.value.map { ($0 as? NIOSSHError)?.type },
            [.channelResourceLimit, .channelResourceLimit]
        )
        XCTAssertFalse(h.delegate._channel.isActive)
        XCTAssertThrowsError(try h.delegate._channel.throwIfErrorCaught())
        // The smaller message would fit again, but must not leave a gap.
        h.multiplexer.writeFromChannel(.requestFailure, nil)
        self.setKeyExchange(false, h)
        XCTAssertEqual(h.delegate.writes.count, before)
    }

    func testTheEndOfTheConnectionFailsHeldWrites() throws {
        for handlerRemoved in [false, true] {
            let h = self.harness()
            defer { h.finish() }
            let (child, _) = try self.activeAbortTestChild(h, peerID: 96)
            let before = h.delegate.writes.count
            self.setKeyExchange(true, h)
            let held = self.write("held", to: child)
            if handlerRemoved {
                h.multiplexer.parentHandlerRemoved()
            } else {
                h.multiplexer.parentChannelInactive()
            }
            XCTAssertThrowsError(try XCTUnwrap(held.value).get()) {
                XCTAssertEqual($0 as? ChannelError, .ioOnClosedChannel)
            }
            self.setKeyExchange(false, h)
            XCTAssertEqual(h.delegate.writes.count, before)
        }
    }
}
