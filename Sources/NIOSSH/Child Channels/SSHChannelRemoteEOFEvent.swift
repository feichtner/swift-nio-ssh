//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2026 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

/// The peer sent `SSH_MSG_CHANNEL_EOF` on a child that allows remote half-closure.
///
/// Fired inbound immediately, without read demand, so a consumer holding zero
/// read credit learns of the EOF while the peer keeps the channel half-open.
/// The ordered `ChannelEvent.inputClosed` is still delivered after all earlier
/// data, on the next satisfied read or when the child terminates. It may also
/// follow a local close whose peer CLOSE is outstanding. Never fired twice, and
/// never fired when remote half-closure is disallowed.
public struct SSHChannelRemoteEOFEvent: Sendable, Hashable {
    public init() {}
}
