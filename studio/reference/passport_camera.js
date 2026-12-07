function initPassportCamera(get) {
  const sources = get("sources"),
    toggle = get("toggle"),
    discover = get("discover");
  const video = get("video"),
    message = get("cameraMessage");
  const media = navigator.mediaDevices;
  let stream = null,
    pending = false,
    requestId = 0,
    inventoryId = 0;
  const isIPhone = (d) =>
    /iphone|continuity camera/i.test(d.label) &&
    !/desk view/i.test(d.label);
  function updateControls() {
    sources.hidden = !!stream;
    discover.hidden = !!stream;
    toggle.disabled = !sources.value && !stream && !pending;
    toggle.textContent = stream
      ? "Stop camera"
      : pending
        ? "Cancel"
        : "Start camera";
    sources.disabled = pending || sources.options.length <= 1;
    discover.disabled = pending || !!stream;
  }
  function stopCamera(
    text = "Choose your iPhone and start the preview. Use Find cameras if the list is empty.",
  ) {
    requestId++;
    pending = false;
    stream?.getTracks().forEach((track) => track.stop());
    stream = null;
    video.srcObject = null;
    message.hidden = false;
    message.textContent = text;
    updateControls();
  }
  async function refreshSources() {
    if (!media?.enumerateDevices) return [];
    const id = ++inventoryId;
    const named = (await media.enumerateDevices()).filter(
      (d) => d.kind === "videoinput" && d.deviceId && d.label,
    );
    if (id !== inventoryId) return [];
    let preferred = "";
    try { preferred = localStorage.getItem("passport-demo-camera") || ""; } catch {}
    const current = sources.value || preferred;
    const phones = named.filter(isIPhone);
    sources.replaceChildren(new Option("Select a camera", ""));
    for (const d of named) sources.add(new Option(d.label, d.deviceId));
    sources.value = named.some((d) => d.deviceId === current)
      ? current
      : phones.length === 1
        ? phones[0].deviceId
        : "";
    if (
      stream &&
      !named.some(
        (d) =>
          d.deviceId === stream.getVideoTracks()[0]?.getSettings().deviceId,
      )
    ) {
      stopCamera(
        "Camera disconnected. Reconnect your iPhone and find cameras again.",
      );
    }
    updateControls();
    return named;
  }
  function cameraError(e) {
    return (
      {
        NotAllowedError:
          "Allow camera access in this browser, then choose Find cameras.",
        NotFoundError:
          "Connect your iPhone, lock it, and select Find cameras again.",
        OverconstrainedError:
          "The selected camera is no longer available. Find cameras again.",
        NotReadableError:
          "The selected camera is busy. Close its other preview and try again.",
      }[e.name] || e.message
    );
  }
  async function findCameras() {
    if (!media?.getUserMedia) {
      stopCamera(
        "Open this local page in Safari or Chrome to choose your iPhone.",
      );
      return;
    }
    const id = ++requestId;
    pending = true;
    updateControls();
    try {
      let named = await refreshSources();
      if (id !== requestId) return;
      if (!named.length) {
        message.textContent =
          "Allow camera access to reveal camera names. The preview stays off.";
        const permissionStream = await media.getUserMedia({
          audio: false,
          video: true,
        });
        try {
          if (id !== requestId) return;
          named = await refreshSources();
        } finally {
          permissionStream.getTracks().forEach((track) => track.stop());
        }
      }
      if (id !== requestId) return;
      pending = false;
      updateControls();
      if (!stream)
        message.textContent = sources.value
          ? "Camera selected. Start the preview when you’re ready."
          : "Choose your iPhone from the list. If it’s missing, lock it near your Mac or connect it by USB, then find cameras again.";
    } catch (e) {
      if (id === requestId) stopCamera(cameraError(e));
    }
  }
  async function startCamera() {
    const device = sources.value;
    if (!device) return;
    stopCamera("Opening the selected camera…");
    const id = requestId;
    pending = true;
    updateControls();
    try {
      const captured = await media.getUserMedia({
        audio: false,
        video: {
          deviceId: { exact: device },
          width: { ideal: 1920 },
          height: { ideal: 1080 },
        },
      });
      if (id !== requestId) {
        captured.getTracks().forEach((track) => track.stop());
        return;
      }
      stream = captured;
      const track = stream.getVideoTracks()[0];
      track.onended = () => {
        if (id === requestId) {
          stopCamera(
            "Camera disconnected. Reconnect your iPhone and find cameras again.",
          );
          refreshSources().catch(() => {});
        }
      };
      video.srcObject = stream;
      await video.play();
      if (id === requestId) {
        pending = false;
        message.hidden = true;
        updateControls();
      }
    } catch (e) {
      if (id === requestId) stopCamera(cameraError(e));
    }
  }
  toggle.onclick = () => (stream || pending ? stopCamera() : startCamera());
  discover.onclick = findCameras;
  sources.onchange = () => {
    try { localStorage.setItem("passport-demo-camera", sources.value); } catch {}
    stopCamera();
  };
  media?.addEventListener?.("devicechange", () =>
    refreshSources().catch(() => {}),
  );
  window.addEventListener("pagehide", () => stopCamera());

  return { refreshSources, stopCamera };
}
