------------------------ MODULE OpenDisplaySession ------------------------
(*
  Formal TLA+ model of the clean-room OpenDisplay (pv 3) sender session,
  codec negotiation / HEVC runtime fallback, and UDP cursor side-channel
  state machine in `src/protocol/opendisplay.rs` and
  `src/transport/opendisplay.rs`.

  Code correspondence:
    - `negotiate_stream_plan()` & `start_capture_with_hevc_fallback()`
    - `UdpCursorTracker` (`Disabled`, `Probing`, `Confirmed`, `FallbackTcp`)
    - `run_session_loop()` (welcome -> streamConfig -> IDR first -> frames,
      re-hello rotation rebuild, silence timeout / closing / sleeping teardown)

  Guards Invariants:
    - OD-1 (UsbNeverUsesUdp):
        On USB (`usbmuxd`) transport, `udpState` NEVER enters `"probing"` or
        `"confirmed"` and no UDP cursor datagram is ever emitted.
    - OD-2 (HevcRequiresOfferAndSupport):
        `activeCodec = "hevc"` holds ONLY if receiver affirmatively offered
        HEVC in `hello.videoCaps`, sender supports hardware HEVC, policy allows
        HEVC, and `hevcFailed = FALSE` for the current session.
    - OD-3 (StreamConfigBeforeVideo):
        Video frames (`framesSent > 0`) are transmitted ONLY while streaming
        after BOTH `welcomeSent` and `streamConfigSent` with
        `streamConfigCodec = activeCodec`.
    - OD-4 (UdpCursorMirroringAndAckSafety):
        `udpState = "confirmed"` requires `ackReceived = TRUE` on Wi-Fi with
        UDP enabled and offered; while `udpState = "probing"`, every cursor
        position mirrors onto TCP (`lastTcpCursorSeq = cursorSeq`) so a
        firewalled UDP 9001 port can never starve cursor visibility.
    - OD-5 (CleanResetOnDisconnect):
        When `phase = "disconnected"`, `hevcFailed`, `welcomeSent`,
        `streamConfigSent`, `udpState`, `ackReceived`, and `cursorSeq` are all
        reset cleanly so no stale session state leaks across reconnects.
*)

EXTENDS Naturals

CONSTANTS
    MaxCursorSeq,
    MaxFrames

VARIABLES
    phase,               \* "disconnected" | "awaiting_hello" | "streaming"
    transport,           \* "wifi" | "usb"
    senderSupportsHevc,  \* BOOLEAN
    preferHevc,          \* BOOLEAN
    udpPolicyEnabled,    \* BOOLEAN
    receiverOffersHevc,  \* BOOLEAN
    receiverOffersUdp,   \* BOOLEAN
    hevcFailed,          \* BOOLEAN (sticky for current session only)
    activeCodec,         \* "none" | "h264" | "hevc"
    welcomeSent,         \* BOOLEAN
    streamConfigSent,    \* BOOLEAN
    streamConfigCodec,   \* "none" | "h264" | "hevc"
    awaitingFirstIdr,    \* BOOLEAN
    framesSent,          \* 0..MaxFrames
    udpState,            \* "disabled" | "probing" | "confirmed" | "fallback_tcp"
    ackReceived,         \* BOOLEAN
    cursorSeq,           \* 0..MaxCursorSeq
    probingSinceSeq,     \* 0..MaxCursorSeq (cursorSeq when current probe flow began)
    lastTcpCursorSeq,    \* 0..MaxCursorSeq
    lastUdpCursorSeq     \* 0..MaxCursorSeq

vars == <<
    phase, transport, senderSupportsHevc, preferHevc, udpPolicyEnabled,
    receiverOffersHevc, receiverOffersUdp, hevcFailed, activeCodec,
    welcomeSent, streamConfigSent, streamConfigCodec, awaitingFirstIdr,
    framesSent, udpState, ackReceived, cursorSeq, probingSinceSeq,
    lastTcpCursorSeq, lastUdpCursorSeq
>>

ChosenCodec(offerHevc, failed) ==
    IF offerHevc /\ senderSupportsHevc /\ preferHevc /\ ~failed
    THEN "hevc"
    ELSE "h264"

NextUdpState(tr, pol, offerUdp, curState) ==
    IF tr = "usb" \/ ~pol \/ ~offerUdp THEN "disabled"
    ELSE IF curState \in {"probing", "confirmed"} THEN curState
    ELSE "probing"

TypeOK ==
    /\ phase \in {"disconnected", "awaiting_hello", "streaming"}
    /\ transport \in {"wifi", "usb"}
    /\ senderSupportsHevc \in BOOLEAN
    /\ preferHevc \in BOOLEAN
    /\ udpPolicyEnabled \in BOOLEAN
    /\ receiverOffersHevc \in BOOLEAN
    /\ receiverOffersUdp \in BOOLEAN
    /\ hevcFailed \in BOOLEAN
    /\ activeCodec \in {"none", "h264", "hevc"}
    /\ welcomeSent \in BOOLEAN
    /\ streamConfigSent \in BOOLEAN
    /\ streamConfigCodec \in {"none", "h264", "hevc"}
    /\ awaitingFirstIdr \in BOOLEAN
    /\ framesSent \in 0..MaxFrames
    /\ udpState \in {"disabled", "probing", "confirmed", "fallback_tcp"}
    /\ ackReceived \in BOOLEAN
    /\ cursorSeq \in 0..MaxCursorSeq
    /\ probingSinceSeq \in 0..MaxCursorSeq
    /\ lastTcpCursorSeq \in 0..MaxCursorSeq
    /\ lastUdpCursorSeq \in 0..MaxCursorSeq

Init ==
    /\ phase = "disconnected"
    /\ transport \in {"wifi", "usb"}
    /\ senderSupportsHevc \in BOOLEAN
    /\ preferHevc \in BOOLEAN
    /\ udpPolicyEnabled \in BOOLEAN
    /\ receiverOffersHevc = FALSE
    /\ receiverOffersUdp = FALSE
    /\ hevcFailed = FALSE
    /\ activeCodec = "none"
    /\ welcomeSent = FALSE
    /\ streamConfigSent = FALSE
    /\ streamConfigCodec = "none"
    /\ awaitingFirstIdr = TRUE
    /\ framesSent = 0
    /\ udpState = "disabled"
    /\ ackReceived = FALSE
    /\ cursorSeq = 0
    /\ probingSinceSeq = 0
    /\ lastTcpCursorSeq = 0
    /\ lastUdpCursorSeq = 0

\* Sender dials a receiver over Wi-Fi TCP 9000 or USB usbmuxd:9000.
Dial(tr) ==
    /\ phase = "disconnected"
    /\ tr \in {"wifi", "usb"}
    /\ phase' = "awaiting_hello"
    /\ transport' = tr
    /\ UNCHANGED <<
        senderSupportsHevc, preferHevc, udpPolicyEnabled,
        receiverOffersHevc, receiverOffersUdp, hevcFailed, activeCodec,
        welcomeSent, streamConfigSent, streamConfigCodec, awaitingFirstIdr,
        framesSent, udpState, ackReceived, cursorSeq, probingSinceSeq,
        lastTcpCursorSeq, lastUdpCursorSeq
       >>

\* Initial hello arrives: sender replies welcome, negotiates codec, starts capture
\* (with optional immediate HEVC->H.264 fallback), sends streamConfig before video.
ReceiveInitialHello(offerHevc, offerUdp, hevcStartFails) ==
    /\ phase = "awaiting_hello"
    /\ offerHevc \in BOOLEAN
    /\ offerUdp \in BOOLEAN
    /\ hevcStartFails \in BOOLEAN
    /\ LET wantHevc == ChosenCodec(offerHevc, FALSE) = "hevc"
           didFail  == wantHevc /\ hevcStartFails
           codec    == ChosenCodec(offerHevc, didFail)
           nextUdp  == NextUdpState(transport, udpPolicyEnabled, offerUdp, "disabled")
       IN
       /\ phase' = "streaming"
       /\ receiverOffersHevc' = offerHevc
       /\ receiverOffersUdp' = offerUdp
       /\ hevcFailed' = didFail
       /\ activeCodec' = codec
       /\ welcomeSent' = TRUE
       /\ streamConfigSent' = TRUE
       /\ streamConfigCodec' = codec
       /\ awaitingFirstIdr' = TRUE
       /\ framesSent' = 0
       /\ udpState' = nextUdp
       /\ ackReceived' = FALSE
       /\ probingSinceSeq' = cursorSeq
       /\ UNCHANGED <<
            transport, senderSupportsHevc, preferHevc, udpPolicyEnabled,
            cursorSeq, lastTcpCursorSeq, lastUdpCursorSeq
          >>

\* Re-hello mid-session (rotation / resize / cursorPort withdrawal or offer).
ReceiveReHello(offerHevc, offerUdp, hevcStartFails) ==
    /\ phase = "streaming"
    /\ offerHevc \in BOOLEAN
    /\ offerUdp \in BOOLEAN
    /\ hevcStartFails \in BOOLEAN
    /\ LET wantHevc == ChosenCodec(offerHevc, hevcFailed) = "hevc"
           didFail  == hevcFailed \/ (wantHevc /\ hevcStartFails)
           codec    == ChosenCodec(offerHevc, didFail)
           nextUdp  == NextUdpState(transport, udpPolicyEnabled, offerUdp, udpState)
       IN
       /\ receiverOffersHevc' = offerHevc
       /\ receiverOffersUdp' = offerUdp
       /\ hevcFailed' = didFail
       /\ activeCodec' = codec
       /\ welcomeSent' = TRUE
       /\ streamConfigSent' = TRUE
       /\ streamConfigCodec' = codec
       /\ awaitingFirstIdr' = TRUE
       /\ udpState' = nextUdp
       /\ ackReceived' = IF nextUdp = "confirmed" THEN ackReceived ELSE FALSE
       /\ probingSinceSeq' = IF nextUdp = "probing" /\ udpState # "probing" THEN cursorSeq ELSE probingSinceSeq
       /\ UNCHANGED <<
            phase, transport, senderSupportsHevc, preferHevc, udpPolicyEnabled,
            framesSent, cursorSeq, lastTcpCursorSeq, lastUdpCursorSeq
          >>

\* Send an IDR keyframe (mandatory as first frame after connect / rebuild).
SendIdrFrame ==
    /\ phase = "streaming"
    /\ welcomeSent
    /\ streamConfigSent
    /\ streamConfigCodec = activeCodec
    /\ framesSent < MaxFrames
    /\ framesSent' = framesSent + 1
    /\ awaitingFirstIdr' = FALSE
    /\ UNCHANGED <<
        phase, transport, senderSupportsHevc, preferHevc, udpPolicyEnabled,
        receiverOffersHevc, receiverOffersUdp, hevcFailed, activeCodec,
        welcomeSent, streamConfigSent, streamConfigCodec,
        udpState, ackReceived, cursorSeq, probingSinceSeq, lastTcpCursorSeq, lastUdpCursorSeq
       >>

\* Send a non-IDR delta frame (only allowed after first IDR has been sent).
SendDeltaFrame ==
    /\ phase = "streaming"
    /\ welcomeSent
    /\ streamConfigSent
    /\ ~awaitingFirstIdr
    /\ framesSent < MaxFrames
    /\ framesSent' = framesSent + 1
    /\ UNCHANGED <<
        phase, transport, senderSupportsHevc, preferHevc, udpPolicyEnabled,
        receiverOffersHevc, receiverOffersUdp, hevcFailed, activeCodec,
        welcomeSent, streamConfigSent, streamConfigCodec, awaitingFirstIdr,
        udpState, ackReceived, cursorSeq, probingSinceSeq, lastTcpCursorSeq, lastUdpCursorSeq
       >>

\* Receiver requests keyframe (`kf`).
ReceiveKeyframeRequest ==
    /\ phase = "streaming"
    /\ awaitingFirstIdr' = TRUE
    /\ UNCHANGED <<
        phase, transport, senderSupportsHevc, preferHevc, udpPolicyEnabled,
        receiverOffersHevc, receiverOffersUdp, hevcFailed, activeCodec,
        welcomeSent, streamConfigSent, streamConfigCodec, framesSent,
        udpState, ackReceived, cursorSeq, probingSinceSeq, lastTcpCursorSeq, lastUdpCursorSeq
       >>

\* Emit one cursor update following `UdpCursorTracker::next_cursor_delivery`.
SendCursorUpdate ==
    /\ phase = "streaming"
    /\ cursorSeq < MaxCursorSeq
    /\ LET nextSeq == cursorSeq + 1
           sendUdp == udpState \in {"probing", "confirmed"}
           sendTcp == udpState \in {"disabled", "probing", "fallback_tcp"}
       IN
       /\ cursorSeq' = nextSeq
       /\ lastUdpCursorSeq' = IF sendUdp THEN nextSeq ELSE lastUdpCursorSeq
       /\ lastTcpCursorSeq' = IF sendTcp THEN nextSeq ELSE lastTcpCursorSeq
       /\ UNCHANGED <<
            phase, transport, senderSupportsHevc, preferHevc, udpPolicyEnabled,
            receiverOffersHevc, receiverOffersUdp, hevcFailed, activeCodec,
            welcomeSent, streamConfigSent, streamConfigCodec, awaitingFirstIdr,
            framesSent, udpState, ackReceived, probingSinceSeq
          >>

\* Receiver confirms UDP cursor delivery via `cursorAck` over TCP.
\* Requires at least one probe datagram sent in THIS probe flow (`lastUdpCursorSeq > probingSinceSeq`).
ReceiveCursorAck ==
    /\ phase = "streaming"
    /\ udpState = "probing"
    /\ lastUdpCursorSeq > probingSinceSeq
    /\ udpState' = "confirmed"
    /\ ackReceived' = TRUE
    /\ UNCHANGED <<
        phase, transport, senderSupportsHevc, preferHevc, udpPolicyEnabled,
        receiverOffersHevc, receiverOffersUdp, hevcFailed, activeCodec,
        welcomeSent, streamConfigSent, streamConfigCodec, awaitingFirstIdr,
        framesSent, cursorSeq, probingSinceSeq, lastTcpCursorSeq, lastUdpCursorSeq
       >>

\* UDP cursor probe timeout or send error -> fallback to TCP.
UdpCursorFallback ==
    /\ phase = "streaming"
    /\ udpState \in {"probing", "confirmed"}
    /\ udpState' = "fallback_tcp"
    /\ ackReceived' = FALSE
    /\ UNCHANGED <<
        phase, transport, senderSupportsHevc, preferHevc, udpPolicyEnabled,
        receiverOffersHevc, receiverOffersUdp, hevcFailed, activeCodec,
        welcomeSent, streamConfigSent, streamConfigCodec, awaitingFirstIdr,
        framesSent, cursorSeq, probingSinceSeq, lastTcpCursorSeq, lastUdpCursorSeq
       >>

\* Clean disconnect (`closing`, `sleeping`, silence timeout, or user stop).
Disconnect ==
    /\ phase # "disconnected"
    /\ phase' = "disconnected"
    /\ receiverOffersHevc' = FALSE
    /\ receiverOffersUdp' = FALSE
    /\ hevcFailed' = FALSE
    /\ activeCodec' = "none"
    /\ welcomeSent' = FALSE
    /\ streamConfigSent' = FALSE
    /\ streamConfigCodec' = "none"
    /\ awaitingFirstIdr' = TRUE
    /\ framesSent' = 0
    /\ udpState' = "disabled"
    /\ ackReceived' = FALSE
    /\ cursorSeq' = 0
    /\ probingSinceSeq' = 0
    /\ lastTcpCursorSeq' = 0
    /\ lastUdpCursorSeq' = 0
    /\ UNCHANGED <<transport, senderSupportsHevc, preferHevc, udpPolicyEnabled>>

Next ==
    \/ \E tr \in {"wifi", "usb"} : Dial(tr)
    \/ \E oh, ou, hf \in BOOLEAN : ReceiveInitialHello(oh, ou, hf)
    \/ \E oh, ou, hf \in BOOLEAN : ReceiveReHello(oh, ou, hf)
    \/ SendIdrFrame
    \/ SendDeltaFrame
    \/ ReceiveKeyframeRequest
    \/ SendCursorUpdate
    \/ ReceiveCursorAck
    \/ UdpCursorFallback
    \/ Disconnect

Spec == Init /\ [][Next]_vars

\* ==================== SAFETY INVARIANTS ====================

\* OD-1: USB transport NEVER uses UDP cursor side channel.
OD1_UsbNeverUsesUdp ==
    (transport = "usb") =>
        /\ udpState \notin {"probing", "confirmed"}
        /\ lastUdpCursorSeq = 0

\* OD-2: HEVC is active ONLY when affirmatively offered, supported, enabled, and not failed.
OD2_HevcRequiresOfferAndSupport ==
    (activeCodec = "hevc") =>
        /\ receiverOffersHevc
        /\ senderSupportsHevc
        /\ preferHevc
        /\ ~hevcFailed

\* OD-3: No video frame is ever sent before welcome + matching streamConfig.
OD3_StreamConfigBeforeVideo ==
    (framesSent > 0) =>
        /\ phase = "streaming"
        /\ welcomeSent
        /\ streamConfigSent
        /\ streamConfigCodec = activeCodec
        /\ activeCodec \in {"h264", "hevc"}

\* OD-4: Confirmed UDP requires cursorAck on Wi-Fi after a probe packet in this flow;
\* every cursor sent while Probing mirrors onto TCP so a firewalled UDP port never starves cursor updates.
OD4_UdpCursorMirroringAndAckSafety ==
    /\ (udpState = "confirmed") =>
        (transport = "wifi" /\ udpPolicyEnabled /\ receiverOffersUdp /\ ackReceived /\ lastUdpCursorSeq > probingSinceSeq)
    /\ (udpState = "probing" /\ cursorSeq > probingSinceSeq) =>
        (lastTcpCursorSeq = cursorSeq /\ lastUdpCursorSeq = cursorSeq)
    /\ lastTcpCursorSeq <= cursorSeq
    /\ lastUdpCursorSeq <= cursorSeq

\* OD-5: Disconnected state holds zero stale session state.
OD5_CleanResetOnDisconnect ==
    (phase = "disconnected") =>
        /\ ~hevcFailed
        /\ activeCodec = "none"
        /\ ~welcomeSent
        /\ ~streamConfigSent
        /\ udpState = "disabled"
        /\ ~ackReceived
        /\ cursorSeq = 0
        /\ framesSent = 0

=============================================================================
