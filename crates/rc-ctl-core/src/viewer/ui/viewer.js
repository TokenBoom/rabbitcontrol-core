"use strict";

(function () {
  const canvas = document.getElementById("videoCanvas");
  const ctx = canvas.getContext("2d");
  const overlayMsg = document.getElementById("overlayMsg");
  const connDot = document.getElementById("connDot");
  const sessionLabel = document.getElementById("sessionLabel");
  const controlBadge = document.getElementById("controlBadge");
  const agentCursor = document.getElementById("agentCursor");
  const statusVideo = document.getElementById("statusVideo");
  const statusTransport = document.getElementById("statusTransport");
  const statusFps = document.getElementById("statusFps");
  const stageWrap = document.getElementById("stageWrap");
  const headlessBanner = document.getElementById("headlessBanner");

  const btnPause = document.getElementById("btnPause");
  const btnResume = document.getElementById("btnResume");
  const btnTakeover = document.getElementById("btnTakeover");
  const btnRelease = document.getElementById("btnRelease");
  const btnUnlock = document.getElementById("btnUnlock");
  const btnDisconnect = document.getElementById("btnDisconnect");

  const unlockModal = document.getElementById("unlockModal");
  const unlockForm = document.getElementById("unlockForm");
  const unlockInput = document.getElementById("unlockInput");
  const unlockErr = document.getElementById("unlockErr");
  const btnUnlockCancel = document.getElementById("btnUnlockCancel");

  let ws = null;
  let csrfToken = "";
  let currentSnapshot = null;
  let decoder = null;
  let decoderCodec = "";
  let decoderCodecByte = 0;
  let webcodecsFailed = false;
  let decodeErrorCount = 0;
  let waitingKeyframe = true;
  let lastVideoSeq = -1;
  let previewTimer = null;
  let frameCountWindow = 0;
  let lastFpsAt = performance.now();
  let unlockDismissed = false;
  let activeMouseButtons = 0;
  let terminalOverlayShown = false;

  const STATE_LABELS = {
    agent_control: "Agent 控制中",
    human_paused: "已暂停 Agent",
    human_takeover: "人工接管中",
    observe_only: "仅观看模式",
  };

  function setOverlay(text) {
    if (text) {
      overlayMsg.textContent = text;
      overlayMsg.hidden = false;
    } else {
      overlayMsg.hidden = true;
    }
  }

  function sendWsJson(obj) {
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify(obj));
    }
  }

  // 计算 object-fit: contain 下画布内部真实画面子矩形（相对于 canvasBox/视口）。
  function getCanvasContentRect() {
    const rect = canvas.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return null;
    const cw = canvas.width || rect.width;
    const ch = canvas.height || rect.height;
    const scale = Math.min(rect.width / cw, rect.height / ch);
    const drawW = cw * scale;
    const drawH = ch * scale;
    const offsetX = (rect.width - drawW) / 2;
    const offsetY = (rect.height - drawH) / 2;
    return {
      left: rect.left + offsetX,
      top: rect.top + offsetY,
      offsetX: offsetX,
      offsetY: offsetY,
      width: drawW,
      height: drawH,
    };
  }

  function updateUi(snap) {
    currentSnapshot = snap;
    sessionLabel.textContent = snap.alias ? snap.alias + " (" + snap.session_id + ")" : snap.session_id;
    controlBadge.textContent = STATE_LABELS[snap.control_state] || snap.control_state;
    controlBadge.dataset.state = snap.control_state;
    statusTransport.textContent = "链路: " + (snap.transport || "协商中");

    const isObserve = snap.control_state === "observe_only";
    const isAgent = snap.control_state === "agent_control";
    const isPaused = snap.control_state === "human_paused";
    const isTakeover = snap.control_state === "human_takeover";

    btnPause.hidden = isObserve || !isAgent;
    btnResume.hidden = isObserve || !isPaused;
    btnTakeover.hidden = isObserve || isTakeover;
    btnRelease.hidden = !isTakeover;
    btnUnlock.hidden = isObserve || !snap.host_locked;

    if (headlessBanner) {
      if (snap.no_display_output) {
        headlessBanner.textContent = snap.no_display_hint || "远端主机当前无显示器输出";
        headlessBanner.hidden = false;
      } else {
        headlessBanner.hidden = true;
      }
    }

    if (snap.unlock_state !== "pending_user_input") {
      unlockDismissed = false;
    }
    if (snap.unlock_state === "pending_user_input" && unlockModal.hidden && !unlockDismissed) {
      unlockModal.hidden = false;
      unlockErr.hidden = true;
      unlockInput.focus();
    } else if (snap.unlock_state === "verified") {
      unlockModal.hidden = true;
    } else if (snap.unlock_state && typeof snap.unlock_state === "object" && snap.unlock_state.failed) {
      let errText = snap.unlock_state.failed;
      if (snap.unlock_retry_after_secs && snap.unlock_retry_after_secs > 0 && !String(errText).includes(String(snap.unlock_retry_after_secs))) {
        errText = errText + "（请等待 " + snap.unlock_retry_after_secs + " 秒后重试）";
      }
      unlockErr.textContent = errText;
      unlockErr.hidden = false;
    }

    if (snap.agent_cursor_norm && isAgent) {
      const box = getCanvasContentRect();
      if (box && box.width > 0 && box.height > 0) {
        const px = box.offsetX + (snap.agent_cursor_norm[0] / 65535) * box.width;
        const py = box.offsetY + (snap.agent_cursor_norm[1] / 65535) * box.height;
        agentCursor.style.left = px.toFixed(1) + "px";
        agentCursor.style.top = py.toFixed(1) + "px";
        agentCursor.hidden = false;
      }
    } else {
      agentCursor.hidden = true;
    }

    if (snap.lifecycle === "closed" || snap.lifecycle === "preempted") {
      terminalOverlayShown = true;
      setOverlay(snap.last_error || "会话已结束");
      connDot.classList.remove("live");
    } else if (snap.lifecycle === "reconnecting") {
      setOverlay("网络波动，正在自动重连…");
      connDot.classList.remove("live");
    }
  }

  function recordRenderedFrame(w, h, modeTag) {
    frameCountWindow += 1;
    const now = performance.now();
    if (now - lastFpsAt >= 1000) {
      const fps = Math.round((frameCountWindow * 1000) / (now - lastFpsAt));
      statusFps.textContent = "FPS: " + fps;
      frameCountWindow = 0;
      lastFpsAt = now;
    }
    statusVideo.textContent = "视频: " + w + "x" + h + " (" + modeTag + ")";
    setOverlay("");
  }

  function startPreviewFallback() {
    webcodecsFailed = true;
    if (decoder) {
      try { decoder.close(); } catch (_) {}
      decoder = null;
    }
    if (previewTimer) return;
    previewTimer = setInterval(function () {
      sendWsJson({ type: "preview_frame" });
    }, 200);
    sendWsJson({ type: "preview_frame" });
  }

  function hexByte(v) {
    return (v & 0xff).toString(16).padStart(2, "0");
  }

  // 从 Annex-B H.264 关键帧中提取 SPS（NAL type 7）构造精确 avc1.PPCCLL 字符串。
  function detectH264CodecString(payload) {
    for (let i = 0; i + 6 < payload.length; i++) {
      let startLen = 0;
      if (payload[i] === 0 && payload[i + 1] === 0 && payload[i + 2] === 1) {
        startLen = 3;
      } else if (
        payload[i] === 0 &&
        payload[i + 1] === 0 &&
        payload[i + 2] === 0 &&
        payload[i + 3] === 1
      ) {
        startLen = 4;
      }
      if (startLen > 0) {
        const nalIdx = i + startLen;
        if (nalIdx + 3 < payload.length && (payload[nalIdx] & 0x1f) === 7) {
          return (
            "avc1." +
            hexByte(payload[nalIdx + 1]) +
            hexByte(payload[nalIdx + 2]) +
            hexByte(payload[nalIdx + 3])
          );
        }
      }
    }
    return "avc1.640034";
  }

  function codecStringFor(codecByte, payload) {
    if (codecByte === 2) return "hev1.1.6.L153.B0";
    if (codecByte === 3) return "av01.0.08M.08";
    return detectH264CodecString(payload);
  }

  function handleDecoderRecovery() {
    decodeErrorCount += 1;
    if (decoder) {
      try { decoder.close(); } catch (_) {}
      decoder = null;
    }
    decoderCodec = "";
    decoderCodecByte = 0;
    waitingKeyframe = true;
    lastVideoSeq = -1;
    if (decodeErrorCount > 2) {
      startPreviewFallback();
    } else {
      sendWsJson({ type: "request_idr" });
    }
  }

  function ensureWebCodecsDecoder(codecByte, isIdr, payload) {
    if (webcodecsFailed || typeof VideoDecoder === "undefined") {
      startPreviewFallback();
      return null;
    }
    // 关键保护：delta/P 帧不含 SPS，严禁对 P 帧重解析 codec 字符串导致每帧销毁重建解码器。
    if (!isIdr && decoder && decoder.state === "configured" && decoderCodecByte === codecByte) {
      return decoder;
    }
    const codecStr = codecStringFor(codecByte, payload);
    if (
      decoder &&
      decoderCodecByte === codecByte &&
      decoderCodec === codecStr &&
      decoder.state === "configured"
    ) {
      return decoder;
    }
    if (decoder) {
      try { decoder.close(); } catch (_) {}
      decoder = null;
    }
    try {
      decoder = new VideoDecoder({
        output: function (frame) {
          decodeErrorCount = 0;
          if (canvas.width !== frame.displayWidth || canvas.height !== frame.displayHeight) {
            canvas.width = frame.displayWidth;
            canvas.height = frame.displayHeight;
          }
          ctx.drawImage(frame, 0, 0);
          recordRenderedFrame(frame.displayWidth, frame.displayHeight, "WebCodecs");
          frame.close();
        },
        error: function () {
          handleDecoderRecovery();
        },
      });
      decoder.configure({ codec: codecStr, optimizeForLatency: true });
      decoderCodec = codecStr;
      decoderCodecByte = codecByte;
      waitingKeyframe = true;
      return decoder;
    } catch (_) {
      startPreviewFallback();
      return null;
    }
  }

  function readU64LeSafe(view, offset) {
    const lo =
      view[offset] |
      (view[offset + 1] << 8) |
      (view[offset + 2] << 16) |
      ((view[offset + 3] << 24) >>> 0);
    const hi =
      view[offset + 4] |
      (view[offset + 5] << 8) |
      (view[offset + 6] << 16) |
      ((view[offset + 7] << 24) >>> 0);
    return (hi >>> 0) * 4294967296 + (lo >>> 0);
  }

  function handleBinaryVideo(buf) {
    if (webcodecsFailed) return;
    const view = new Uint8Array(buf);
    if (view.length < 11 || view[0] !== 0x01) return;
    const isIdr = (view[1] & 0x01) !== 0;
    const codecByte = view[2];
    const seq = readU64LeSafe(view, 3);
    const payload = view.subarray(11);

    if (waitingKeyframe && !isIdr) return;
    if (!isIdr && lastVideoSeq >= 0 && seq !== lastVideoSeq + 1) {
      waitingKeyframe = true;
      lastVideoSeq = -1;
      sendWsJson({ type: "request_idr" });
      return;
    }

    const dec = ensureWebCodecsDecoder(codecByte, isIdr, payload);
    if (!dec) return;
    if (waitingKeyframe && !isIdr) return;
    if (isIdr) waitingKeyframe = false;
    lastVideoSeq = seq;
    try {
      const chunk = new EncodedVideoChunk({
        type: isIdr ? "key" : "delta",
        timestamp: Math.round(performance.now() * 1000),
        data: payload,
      });
      dec.decode(chunk);
    } catch (_) {
      handleDecoderRecovery();
    }
  }

  function handlePreviewPng(b64, w, h) {
    const img = new Image();
    img.onload = function () {
      if (canvas.width !== w || canvas.height !== h) {
        canvas.width = w;
        canvas.height = h;
      }
      ctx.drawImage(img, 0, 0);
      recordRenderedFrame(w, h, "预览回退");
    };
    img.src = "data:image/png;base64," + b64;
  }

  function isHumanTakeover() {
    return currentSnapshot && currentSnapshot.control_state === "human_takeover";
  }

  function mapClientPoint(ev) {
    const box = getCanvasContentRect();
    if (!box || box.width <= 0 || box.height <= 0) return null;
    const rx = Math.max(0, Math.min(1, (ev.clientX - box.left) / box.width));
    const ry = Math.max(0, Math.min(1, (ev.clientY - box.top) / box.height));
    return [Math.round(rx * 65535), Math.round(ry * 65535)];
  }

  window.addEventListener("mousemove", function (ev) {
    if (!isHumanTakeover()) return;
    if (ev.target !== canvas && activeMouseButtons === 0) return;
    const pt = mapClientPoint(ev);
    if (!pt) return;
    sendWsJson({
      type: "human_input",
      control_generation: currentSnapshot.control_generation,
      kind: "move",
      x: pt[0],
      y: pt[1],
    });
  });

  function sendMouseButton(ev, pressed) {
    if (!isHumanTakeover()) return;
    if (pressed) {
      activeMouseButtons |= (1 << ev.button);
      ev.preventDefault();
      stageWrap.focus();
    } else {
      if ((activeMouseButtons & (1 << ev.button)) === 0 && ev.target !== canvas) {
        return;
      }
      activeMouseButtons &= ~(1 << ev.button);
      ev.preventDefault();
    }
    const pt = mapClientPoint(ev);
    if (pt) {
      sendWsJson({
        type: "human_input",
        control_generation: currentSnapshot.control_generation,
        kind: "move",
        x: pt[0],
        y: pt[1],
      });
    }
    sendWsJson({
      type: "human_input",
      control_generation: currentSnapshot.control_generation,
      kind: "button",
      button: ev.button,
      pressed: pressed,
    });
  }

  canvas.addEventListener("mousedown", function (ev) { sendMouseButton(ev, true); });
  window.addEventListener("mouseup", function (ev) { sendMouseButton(ev, false); });
  canvas.addEventListener("contextmenu", function (ev) { if (isHumanTakeover()) ev.preventDefault(); });

  function scaleWheelDelta(raw, invert) {
    if (raw === 0) return 0;
    const signed = invert ? -raw : raw;
    const scaled = Math.round(signed / 25);
    const nonZero = scaled === 0 ? (signed > 0 ? 1 : -1) : scaled;
    return Math.max(-12, Math.min(12, nonZero));
  }

  canvas.addEventListener("wheel", function (ev) {
    if (!isHumanTakeover()) return;
    ev.preventDefault();
    const dy = scaleWheelDelta(ev.deltaY, true);
    const dx = scaleWheelDelta(ev.deltaX, false);
    if (dy === 0 && dx === 0) return;
    sendWsJson({
      type: "human_input",
      control_generation: currentSnapshot.control_generation,
      kind: "wheel",
      dx: dx,
      dy: dy,
    });
  }, { passive: false });

  function handleKeyEvent(ev, pressed) {
    if (!isHumanTakeover() || !unlockModal.hidden) return;
    if (ev.code === "CapsLock" && ev.repeat) return;
    ev.preventDefault();
    sendWsJson({
      type: "human_input",
      control_generation: currentSnapshot.control_generation,
      kind: "key",
      code: ev.code,
      pressed: pressed,
    });
  }

  window.addEventListener("keydown", function (ev) { handleKeyEvent(ev, true); });
  window.addEventListener("keyup", function (ev) { handleKeyEvent(ev, false); });

  function releaseHumanInputsOnBlur() {
    activeMouseButtons = 0;
    if (isHumanTakeover()) {
      sendWsJson({
        type: "human_release_inputs",
        control_generation: currentSnapshot.control_generation,
      });
    }
  }
  window.addEventListener("blur", releaseHumanInputsOnBlur);
  document.addEventListener("visibilitychange", function () {
    if (document.hidden) releaseHumanInputsOnBlur();
  });

  btnPause.addEventListener("click", function () { sendWsJson({ type: "pause" }); });
  btnResume.addEventListener("click", function () { sendWsJson({ type: "resume" }); });
  btnTakeover.addEventListener("click", function () { sendWsJson({ type: "takeover" }); stageWrap.focus(); });
  btnRelease.addEventListener("click", function () { sendWsJson({ type: "release_takeover" }); });
  btnDisconnect.addEventListener("click", function () { sendWsJson({ type: "disconnect" }); });

  btnUnlock.addEventListener("click", function () {
    unlockDismissed = false;
    unlockModal.hidden = false;
    unlockErr.hidden = true;
    unlockInput.value = "";
    unlockInput.focus();
  });
  btnUnlockCancel.addEventListener("click", function () {
    unlockDismissed = true;
    unlockModal.hidden = true;
    unlockInput.value = "";
    sendWsJson({ type: "unlock_cancel" });
  });
  unlockForm.addEventListener("submit", function (ev) {
    ev.preventDefault();
    const pw = unlockInput.value;
    unlockInput.value = "";
    if (!pw) return;
    sendWsJson({ type: "unlock_submit", password: pw });
  });

  function extractSessionIdFromPath() {
    const prefix = "/view/";
    if (!location.pathname.startsWith(prefix)) return "";
    return decodeURIComponent(location.pathname.slice(prefix.length));
  }

  async function bootstrap() {
    const sid = extractSessionIdFromPath();
    if (!sid) {
      setOverlay("无效的会话路径");
      return;
    }
    try {
      const resp = await fetch("/api/csrf/" + encodeURIComponent(sid), {
        credentials: "same-origin",
      });
      if (!resp.ok) {
        setOverlay("未授权访问，请通过本机 rcctl viewer 重新打开页面");
        return;
      }
      const meta = await resp.json();
      csrfToken = meta.csrf_token;
      const wsProto = location.protocol === "https:" ? "wss://" : "ws://";
      const wsUrl = wsProto + location.host + meta.ws_path + "?csrf=" + encodeURIComponent(csrfToken);
      ws = new WebSocket(wsUrl);
      ws.binaryType = "arraybuffer";
      ws.onopen = function () {
        connDot.classList.add("live");
        setOverlay("已连接，等待画面首帧…");
      };
      ws.onmessage = function (ev) {
        if (typeof ev.data !== "string") {
          handleBinaryVideo(ev.data);
          return;
        }
        try {
          const msg = JSON.parse(ev.data);
          if (msg.type === "state" && msg.snapshot) {
            updateUi(msg.snapshot);
          } else if (msg.type === "preview_frame" && msg.png_b64) {
            handlePreviewPng(msg.png_b64, msg.width, msg.height);
          } else if (msg.type === "error" && msg.message) {
            terminalOverlayShown = true;
            setOverlay(msg.message);
          }
        } catch (_) {}
      };
      ws.onclose = function () {
        connDot.classList.remove("live");
        if (previewTimer) {
          clearInterval(previewTimer);
          previewTimer = null;
        }
        if (!terminalOverlayShown) {
          setOverlay("监看连接已断开");
        }
      };
    } catch (_) {
      setOverlay("无法连接本机监看服务");
    }
  }

  bootstrap();
})();
