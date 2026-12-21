//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2020 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

/// Fired on an SSH child channel pipeline as a user inbound event when the peer
/// sends `SSH_MSG_CHANNEL_EOF` and `ChannelOptions.allowRemoteHalfClosure` is enabled.
///
/// Unlike `ChannelEvent.inputClosed`, which remains ordered behind queued inbound
/// `SSHChannelData` and waits for `read()` demand, this event notifies handlers
/// immediately on receipt after the child channel commits its remote-EOF state and
/// enqueues the ordered `.eof` marker.
public struct SSHChannelRemoteEOFEvent: Sendable, Hashable {
    public init() {}
}
