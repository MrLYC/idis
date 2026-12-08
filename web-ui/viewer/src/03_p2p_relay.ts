// ==================== LAN WEBRTC DATACHANNEL P2P RELAY ====================
const P2P_CHUNK_SIZE = 16000;
const P2P_MAX_BUFFERED_BYTES = 384 * 1024;
let myViewerId = null;
let p2pHubEnabled = false;
let p2pParentId = null;
let p2pParentPc = null;
let p2pParentDc = null;
let p2pActive = false;
let p2pLastRecvAt = 0;
let p2pHostLocked = false;
let p2pChildren = new Map(); // childId -> { pc, dc }
let p2pReassembly = new Map(); // "type:seq" -> { total, got, parts, ts }
let p2pTxSeq = 1;
let p2pTimer = null;
let lastStreamMetaJson = null;
let lastMediaPayload = null;
let activeStreamNeedsFreshMs = true;

function isMobileBrowser() {
  return /Android|iPhone|iPad|iPod|Mobile/i.test(navigator.userAgent || '');
}

function getP2pRelayPriority() {
  if (typeof RTCPeerConnection !== 'function' || isViewerHidden()) return 0;
  // Prefer desktop foreground tabs (priority 2, fanout 3); allow foreground mobile/tablet
  // browsers as fallback roots (priority 1, fanout 2) when no desktop viewer is online.
  return isMobileBrowser() ? 1 : 2;
}

function canActAsP2pRelay() {
  return getP2pRelayPriority() > 0;
}

function sendWsJson(obj) {
  if (ws && ws.readyState === WebSocket.OPEN) {
    try { ws.send(JSON.stringify(obj)); } catch (_) {}
  }
}

function updateP2pBadge() {
  const openKids = Array.from(p2pChildren.values()).filter(c => c.dc && c.dc.readyState === 'open').length;
  let text = '';
  let cls = 'ok';
  if (p2pActive && openKids > 0) {
    text = `P2P 加速 · 中继 ${openKids} 人`;
    cls = 'ok';
  } else if (p2pActive) {
    text = 'P2P 局域网加速';
    cls = 'ok';
  } else if (openKids > 0) {
    text = `P2P 根节点 · 中继 ${openKids} 人`;
    cls = 'info';
  }
  for (const id of ['streamP2pBadge', 'fsStreamP2pBadge']) {
    const el = document.getElementById(id);
    if (!el) continue;
    if (!text) {
      el.classList.add('hidden');
    } else {
      el.textContent = text;
      el.className = 'badge ' + cls;
    }
  }
}

function p2pSendChunked(dc, msgType, payloadBytes, childEntry = null) {
  if (!dc || dc.readyState !== 'open') return false;
  if (childEntry && msgType === 5 && childEntry.awaitingIdr) {
    // Child needs a fresh live IDR before any P-frame can be forwarded (protects IPPP DPB).
    return false;
  }
  if ((msgType === 2 || msgType === 5) && dc.bufferedAmount > P2P_MAX_BUFFERED_BYTES) {
    // Isolate slow downstream child: drop this media segment and gate child on next live IDR.
    if (childEntry) childEntry.awaitingIdr = true;
    return false;
  }
  const seq = (p2pTxSeq = (p2pTxSeq + 1) >>> 0) || 1;
  const totalLen = payloadBytes.byteLength;
  const totalChunks = Math.max(1, Math.ceil(totalLen / P2P_CHUNK_SIZE));
  for (let i = 0; i < totalChunks; i++) {
    const start = i * P2P_CHUNK_SIZE;
    const end = Math.min(totalLen, start + P2P_CHUNK_SIZE);
    const slice = payloadBytes.subarray(start, end);
    const pkt = new Uint8Array(9 + slice.byteLength);
    pkt[0] = msgType;
    pkt[1] = (seq >>> 24) & 0xff;
    pkt[2] = (seq >>> 16) & 0xff;
    pkt[3] = (seq >>> 8) & 0xff;
    pkt[4] = seq & 0xff;
    pkt[5] = (i >>> 8) & 0xff;
    pkt[6] = i & 0xff;
    pkt[7] = (totalChunks >>> 8) & 0xff;
    pkt[8] = totalChunks & 0xff;
    pkt.set(slice, 9);
    try { dc.send(pkt); } catch (_) {
      if (childEntry && (msgType === 2 || msgType === 5)) childEntry.awaitingIdr = true;
      return false;
    }
  }
  if (childEntry && msgType === 2) {
    childEntry.awaitingIdr = false;
  }
  return true;
}

function relayToP2pChildren(msgType, payloadBytes) {
  if (p2pChildren.size === 0) return;
  for (const child of p2pChildren.values()) {
    if (child.dc && child.dc.readyState === 'open') {
      p2pSendChunked(child.dc, msgType, payloadBytes, child);
    }
  }
}

function seedP2pChild(child) {
  const dc = child && child.dc;
  if (!dc || dc.readyState !== 'open') return;
  if (lastStreamMetaJson) {
    p2pSendChunked(dc, 3, new TextEncoder().encode(lastStreamMetaJson));
  }
  if (lastInitPayload) {
    p2pSendChunked(dc, 1, lastInitPayload);
  }
  if (lastMediaPayload) {
    // Send static cached IDR preview with msgType=6 (seed-only: does NOT flip child's p2pActive
    // or pause direct WS early, preventing tfdt regression until a fresh live IDR msgType=2 arrives).
    p2pSendChunked(dc, 6, lastMediaPayload);
  }
  child.awaitingIdr = true;
  requestStreamIdr();
}

function closeP2pChild(childId) {
  const entry = p2pChildren.get(childId);
  if (!entry) return;
  p2pChildren.delete(childId);
  if (entry.disconnectTimer) {
    clearTimeout(entry.disconnectTimer);
    entry.disconnectTimer = null;
  }
  try { if (entry.dc) entry.dc.close(); } catch (_) {}
  try { if (entry.pc) entry.pc.close(); } catch (_) {}
  updateP2pBadge();
}

function closeP2pParent(notifyFallbackReason = null) {
  const wasActive = p2pActive || p2pParentId !== null;
  const wasStreamingP2p = p2pActive;
  p2pActive = false;
  p2pParentId = null;
  if (wasStreamingP2p) {
    // Only gate MSE on next live IDR when actually tearing down an active P2P data path
    // (never interrupt an ongoing WS direct stream during initial P2P negotiation).
    mseAwaitingIdr = true;
  }
  p2pReassembly.clear();
  if (p2pParentDc) {
    try { p2pParentDc.onopen = null; p2pParentDc.onmessage = null; p2pParentDc.onclose = null; p2pParentDc.close(); } catch (_) {}
    p2pParentDc = null;
  }
  if (p2pParentPc) {
    if (p2pParentPc._connectDeadline) {
      clearTimeout(p2pParentPc._connectDeadline);
      p2pParentPc._connectDeadline = null;
    }
    if (p2pParentPc._disconnectGrace) {
      clearTimeout(p2pParentPc._disconnectGrace);
      p2pParentPc._disconnectGrace = null;
    }
    try { p2pParentPc.onicecandidate = null; p2pParentPc.ondatachannel = null; p2pParentPc.onconnectionstatechange = null; p2pParentPc.close(); } catch (_) {}
    p2pParentPc = null;
  }
  updateP2pBadge();
  if (notifyFallbackReason && wasActive) {
    sendWsJson({ type: 'p2p_fallback', reason: notifyFallbackReason });
  }
}

function teardownP2p() {
  if (p2pTimer) { clearInterval(p2pTimer); p2pTimer = null; }
  closeP2pParent(null);
  for (const cid of Array.from(p2pChildren.keys())) {
    closeP2pChild(cid);
  }
  myViewerId = null;
  p2pHubEnabled = false;
  p2pHostLocked = false;
  lastStreamMetaJson = null;
  lastMediaPayload = null;
  updateP2pBadge();
}

function ensureP2pTimer() {
  if (p2pTimer) return;
  const pingByte = new Uint8Array([4]);
  p2pTimer = setInterval(() => {
    // 1) Parent sends 1-byte keepalive every 1s so children on static desktops never false-timeout.
    for (const child of p2pChildren.values()) {
      if (child.dc && child.dc.readyState === 'open' && child.dc.bufferedAmount < 65536) {
        try { child.dc.send(pingByte); } catch (_) {}
      }
    }
    // 2) Child stall watchdog: if parent silent >2.5s while active & unlocked, instant WS fallback!
    if (p2pActive && !p2pHostLocked && !isViewerHidden() && p2pLastRecvAt > 0) {
      if (Date.now() - p2pLastRecvAt > 2500) {
        debugTrace('p2p_child_stall_fallback', { parent_id: p2pParentId, silent_ms: Date.now() - p2pLastRecvAt });
        closeP2pParent('stall_timeout');
      }
    }
    // 3) Sweep any stale incomplete reassembly buffers (>3s old)
    const now = Date.now();
    for (const [k, v] of p2pReassembly.entries()) {
      if (now - v.ts > 3000) p2pReassembly.delete(k);
    }
  }, 1000);
}

async function startP2pParentForChild(childId) {
  if (typeof RTCPeerConnection !== 'function') return;
  closeP2pChild(childId);
  const pc = new RTCPeerConnection({ iceServers: [] });
  const dc = pc.createDataChannel('idis-fmp4', { ordered: true });
  dc.binaryType = 'arraybuffer';
  const childEntry = { pc, dc, pendingCandidates: [], awaitingIdr: true, disconnectTimer: null };
  p2pChildren.set(childId, childEntry);
  ensureP2pTimer();

  pc.onicecandidate = (ev) => {
    if (ev.candidate && p2pChildren.get(childId)?.pc === pc) {
      sendWsJson({ type: 'p2p_signal', to: childId, signal: { candidate: ev.candidate } });
    }
  };
  pc.onconnectionstatechange = () => {
    if (p2pChildren.get(childId)?.pc !== pc) return;
    if (pc.connectionState === 'connected') {
      if (childEntry.disconnectTimer) {
        clearTimeout(childEntry.disconnectTimer);
        childEntry.disconnectTimer = null;
      }
      return;
    }
    if (pc.connectionState === 'failed' || pc.connectionState === 'closed') {
      closeP2pChild(childId);
    } else if (pc.connectionState === 'disconnected' && !childEntry.disconnectTimer) {
      childEntry.disconnectTimer = setTimeout(() => {
        childEntry.disconnectTimer = null;
        if (p2pChildren.get(childId)?.pc === pc && pc.connectionState !== 'connected') {
          closeP2pChild(childId);
        }
      }, 3000);
    }
  };
  dc.onopen = () => {
    if (p2pChildren.get(childId)?.pc !== pc) return;
    updateP2pBadge();
    seedP2pChild(childEntry);
  };
  dc.onclose = () => { if (p2pChildren.get(childId)?.pc === pc) closeP2pChild(childId); };
  dc.onerror = () => { if (p2pChildren.get(childId)?.pc === pc) closeP2pChild(childId); };

  try {
    const offer = await pc.createOffer();
    if (p2pChildren.get(childId)?.pc !== pc) return;
    await pc.setLocalDescription(offer);
    if (p2pChildren.get(childId)?.pc !== pc) return;
    sendWsJson({ type: 'p2p_signal', to: childId, signal: { sdp: pc.localDescription } });
  } catch (_) {
    if (p2pChildren.get(childId)?.pc === pc) closeP2pChild(childId);
  }
}

function prepareP2pChildForParent(parentId) {
  if (typeof RTCPeerConnection !== 'function') return;
  closeP2pParent(null);
  p2pParentId = parentId;
  const pc = new RTCPeerConnection({ iceServers: [] });
  pc._pendingCandidates = [];
  pc._connectDeadline = setTimeout(() => {
    if (p2pParentPc === pc && !p2pActive) {
      reportViewerFault('p2p_ice_failed', { reason: 'connect_timeout' });
      closeP2pParent('connect_timeout');
    }
  }, 6000);
  p2pParentPc = pc;
  ensureP2pTimer();

  pc.onicecandidate = (ev) => {
    if (ev.candidate && p2pParentId === parentId) {
      sendWsJson({ type: 'p2p_signal', to: parentId, signal: { candidate: ev.candidate } });
    }
  };
  pc.onconnectionstatechange = () => {
    if (p2pParentPc !== pc) return;
    if (pc.connectionState === 'connected') {
      if (pc._disconnectGrace) {
        clearTimeout(pc._disconnectGrace);
        pc._disconnectGrace = null;
      }
      return;
    }
    if (pc.connectionState === 'failed' || pc.connectionState === 'closed') {
      if (pc.connectionState === 'failed') {
        reportViewerFault('p2p_ice_failed', { reason: 'pc_failed' });
      }
      closeP2pParent('pc_' + pc.connectionState);
    } else if (pc.connectionState === 'disconnected' && !pc._disconnectGrace) {
      pc._disconnectGrace = setTimeout(() => {
        pc._disconnectGrace = null;
        if (p2pParentPc === pc && pc.connectionState !== 'connected') {
          closeP2pParent('pc_disconnected');
        }
      }, 3000);
    }
  };
  pc.ondatachannel = (ev) => {
    if (p2pParentPc !== pc) return;
    const dc = ev.channel;
    dc.binaryType = 'arraybuffer';
    p2pParentDc = dc;
    dc.onopen = () => {
      p2pLastRecvAt = Date.now();
    };
    dc.onmessage = (mev) => {
      if (p2pParentDc !== dc) return;
      onP2pDataMessage(mev.data, parentId);
    };
    dc.onclose = () => {
      if (p2pParentDc === dc) closeP2pParent('dc_closed');
    };
    dc.onerror = () => {
      if (p2pParentDc === dc) closeP2pParent('dc_error');
    };
  };
}

async function handleP2pSignal(fromId, signal) {
  if (!signal) return;
  if (fromId === p2pParentId && p2pParentPc) {
    const pc = p2pParentPc;
    try {
      if (signal.sdp) {
        await pc.setRemoteDescription(new RTCSessionDescription(signal.sdp));
        if (p2pParentPc !== pc) return;
        if (Array.isArray(pc._pendingCandidates) && pc._pendingCandidates.length) {
          const queued = pc._pendingCandidates.splice(0);
          for (const cand of queued) {
            if (p2pParentPc !== pc) return;
            await pc.addIceCandidate(new RTCIceCandidate(cand));
          }
        }
        if (p2pParentPc !== pc) return;
        if (signal.sdp.type === 'offer') {
          const answer = await pc.createAnswer();
          if (p2pParentPc !== pc) return;
          await pc.setLocalDescription(answer);
          if (p2pParentPc !== pc) return;
          sendWsJson({ type: 'p2p_signal', to: fromId, signal: { sdp: pc.localDescription } });
        }
      } else if (signal.candidate) {
        if (!pc.remoteDescription) {
          if (!Array.isArray(pc._pendingCandidates)) pc._pendingCandidates = [];
          pc._pendingCandidates.push(signal.candidate);
        } else {
          await pc.addIceCandidate(new RTCIceCandidate(signal.candidate));
        }
      }
    } catch (_) {
      if (p2pParentPc === pc) closeP2pParent('signal_error');
    }
    return;
  }
  const child = p2pChildren.get(fromId);
  if (child && child.pc) {
    const childPc = child.pc;
    try {
      if (signal.sdp) {
        await childPc.setRemoteDescription(new RTCSessionDescription(signal.sdp));
        if (p2pChildren.get(fromId)?.pc !== childPc) return;
        if (Array.isArray(child.pendingCandidates) && child.pendingCandidates.length) {
          const queued = child.pendingCandidates.splice(0);
          for (const cand of queued) {
            if (p2pChildren.get(fromId)?.pc !== childPc) return;
            await childPc.addIceCandidate(new RTCIceCandidate(cand));
          }
        }
      } else if (signal.candidate) {
        if (!childPc.remoteDescription) {
          child.pendingCandidates.push(signal.candidate);
        } else {
          await childPc.addIceCandidate(new RTCIceCandidate(signal.candidate));
        }
      }
    } catch (_) {
      if (p2pChildren.get(fromId)?.pc === childPc) closeP2pChild(fromId);
    }
  }
}

function onP2pDataMessage(buf, parentId) {
  const bytes = new Uint8Array(buf);
  if (bytes.byteLength === 0) return;
  p2pLastRecvAt = Date.now();
  lastServerActivityAt = Date.now();
  if (bytes[0] === 4) return; // 1-byte keepalive ping
  if (bytes.byteLength < 9) return;
  const msgType = bytes[0];
  const seq = ((bytes[1] << 24) | (bytes[2] << 16) | (bytes[3] << 8) | bytes[4]) >>> 0;
  const chunkIdx = (bytes[5] << 8) | bytes[6];
  const chunkCount = (bytes[7] << 8) | bytes[8];
  if (chunkCount === 0 || chunkIdx >= chunkCount || chunkCount > 256) return;
  const chunkData = bytes.subarray(9);

  let fullPayload = null;
  if (chunkCount === 1) {
    fullPayload = chunkData.slice();
  } else {
    const key = `${msgType}:${seq}`;
    let entry = p2pReassembly.get(key);
    if (!entry) {
      if (p2pReassembly.size >= 8) {
        const oldestKey = p2pReassembly.keys().next().value;
        p2pReassembly.delete(oldestKey);
      }
      entry = { total: chunkCount, got: 0, parts: new Array(chunkCount), ts: Date.now() };
      p2pReassembly.set(key, entry);
    }
    if (!entry.parts[chunkIdx]) {
      entry.parts[chunkIdx] = chunkData.slice();
      entry.got++;
    }
    if (entry.got === entry.total) {
      p2pReassembly.delete(key);
      let totalBytes = 0;
      for (const p of entry.parts) totalBytes += p.byteLength;
      fullPayload = new Uint8Array(totalBytes);
      let off = 0;
      for (const p of entry.parts) {
        fullPayload.set(p, off);
        off += p.byteLength;
      }
    }
  }
  if (!fullPayload) return;

  if (msgType === 3) {
    try {
      const text = new TextDecoder().decode(fullPayload);
      handleStreamMeta(JSON.parse(text), text, true);
    } catch (_) {}
  } else if (msgType === 6) {
    // Static preview IDR from parent: only feed if viewer has not received any live frames yet
    // (never flip p2pActive early or regress MSE tfdt while direct WS is already streaming).
    if (!lastMediaPayload) {
      handleStreamBinary(2, fullPayload, true);
    }
  } else if (msgType === 1 || msgType === 2 || msgType === 5) {
    if (msgType === 2 && !p2pActive && p2pParentId === parentId) {
      p2pActive = true;
      if (p2pParentPc && p2pParentPc._connectDeadline) {
        clearTimeout(p2pParentPc._connectDeadline);
        p2pParentPc._connectDeadline = null;
      }
      updateP2pBadge();
      sendWsJson({ type: 'p2p_active', parent_id: parentId });
    }
    // Map P2P wire msgType 5 (P-frame) -> internal stream binary kind 3.
    handleStreamBinary(msgType === 5 ? 3 : msgType, fullPayload, true);
  }
}

