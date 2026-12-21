(() => {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const reducedMotion = window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches;

  function svgEl(tag, attrs = {}, text) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
    if (text != null) node.textContent = text;
    return node;
  }

  function clearSvg(svg) {
    while (svg.firstChild) svg.removeChild(svg.firstChild);
  }

  function setBars(bars, activeIdx, durationMs, paused = false) {
    bars.forEach((bar, i) => {
      bar.classList.remove("done", "active", "paused");
      void bar.offsetWidth;
      if (i < activeIdx) {
        bar.classList.add("done");
      } else if (i === activeIdx) {
        if (paused || durationMs <= 0) {
          bar.classList.add("paused");
        } else {
          bar.style.setProperty("--dur", durationMs + "ms");
          bar.classList.add("active");
        }
      }
    });
  }

  function attachStepControls(root, bars, { count, getBeat, getPaused, setPaused, jumpTo }) {
    const barsEl = root.querySelector(".story-bars");
    if (!barsEl) return { syncPauseBtn() {} };
    const head = document.createElement("div");
    head.className = "story-head";
    barsEl.parentNode.insertBefore(head, barsEl);
    head.append(barsEl);

    const ctrls = document.createElement("div");
    ctrls.className = "tv-step-controls";
    ctrls.setAttribute("role", "group");
    ctrls.setAttribute("aria-label", "Diagram playback");

    const prevBtn = document.createElement("button");
    prevBtn.type = "button";
    prevBtn.className = "tv-step-btn";
    prevBtn.title = "Previous step";
    prevBtn.setAttribute("aria-label", "Previous step");
    prevBtn.textContent = "‹";

    const pauseBtn = document.createElement("button");
    pauseBtn.type = "button";
    pauseBtn.className = "tv-step-btn";
    pauseBtn.setAttribute("aria-pressed", "false");

    const nextBtn = document.createElement("button");
    nextBtn.type = "button";
    nextBtn.className = "tv-step-btn";
    nextBtn.title = "Next step";
    nextBtn.setAttribute("aria-label", "Next step");
    nextBtn.textContent = "›";

    function syncPauseBtn() {
      const p = getPaused();
      pauseBtn.setAttribute("aria-pressed", String(p));
      pauseBtn.title = p ? "Resume playback" : "Pause playback";
      pauseBtn.setAttribute("aria-label", p ? "Resume playback" : "Pause playback");
      pauseBtn.textContent = p ? "▶" : "❚❚";
    }

    prevBtn.addEventListener("click", () => {
      setPaused(true);
      syncPauseBtn();
      jumpTo((getBeat() - 1 + count) % count);
    });
    nextBtn.addEventListener("click", () => {
      setPaused(true);
      syncPauseBtn();
      jumpTo((getBeat() + 1) % count);
    });
    pauseBtn.addEventListener("click", () => {
      setPaused(!getPaused());
      syncPauseBtn();
      jumpTo(getBeat());
    });
    bars.forEach((bar) =>
      bar.addEventListener("click", () => {
        setPaused(true);
        syncPauseBtn();
        jumpTo(Number(bar.dataset.beat));
      }),
    );

    ctrls.append(prevBtn, pauseBtn, nextBtn);
    head.append(ctrls);
    syncPauseBtn();
    return { syncPauseBtn };
  }

  function watchVisibility(el, onChange) {
    if (!("IntersectionObserver" in window)) {
      onChange(true);
      return;
    }
    const io = new IntersectionObserver(
      (entries) => {
        onChange(entries.some((e) => e.isIntersecting));
      },
      { threshold: 0.2 },
    );
    io.observe(el);
  }

  function mountStoryDiagram(rootId, { svgId, captionId, toggleId, durations, render, onBeat, onResume }) {
    const root = document.getElementById(rootId);
    if (!root) return null;
    const bars = [...root.querySelectorAll(".story-bar")];
    const svg = document.getElementById(svgId);
    const cap = document.getElementById(captionId);
    const toggle = toggleId ? document.getElementById(toggleId) : null;

    let beat = 0;
    let timer = null;
    let subTimer = null;
    let visible = false;
    let paused = false;
    let interrupted = false;

    function play(b) {
      clearTimeout(timer);
      clearTimeout(subTimer);
      interrupted = false;
      if (onResume) onResume();
      beat = b;
      if (onBeat) onBeat(b);
      render(b, { svg, cap, toggle });
      const dur = durations[b];
      if (!reducedMotion && visible && !paused) {
        setBars(bars, b, dur, false);
        timer = setTimeout(() => play((b + 1) % durations.length), dur);
      } else {
        setBars(bars, b, 0, true);
      }
    }

    if (toggle) {
      toggle.addEventListener("change", () => play(beat));
    }
    attachStepControls(root, bars, {
      count: durations.length,
      getBeat: () => beat,
      getPaused: () => paused,
      setPaused: (v) => {
        paused = v;
      },
      jumpTo: (b) => play(b),
    });
    play(0);
    watchVisibility(root, (isVis) => {
      visible = isVis;
      if (isVis && !interrupted) play(beat);
      else {
        clearTimeout(timer);
        clearTimeout(subTimer);
      }
    });

    return {
      svg,
      cap,
      rerender: () => render(beat, { svg, cap, toggle }),
      runInterrupt(btn, firstRender, firstMs, secondRender, secondMs) {
        if (interrupted) return;
        clearTimeout(timer);
        clearTimeout(subTimer);
        interrupted = true;
        btn.disabled = true;
        bars.forEach((bar) => bar.classList.remove("done", "active", "paused"));
        firstRender();
        subTimer = setTimeout(() => {
          secondRender();
          timer = setTimeout(() => {
            interrupted = false;
            btn.disabled = false;
            play(0);
          }, secondMs);
        }, firstMs);
      },
    };
  }

  // --- Chapter 1: Autonomous WAL TV + "Pull the plug" button -----------------

  function drawWalMemBand(svg, scene) {
    const memFill = scene.open ? "#ffffff" : "#fafaf8";
    const memStroke = scene.open ? "#d0d0c8" : "#e6e6e1";
    svg.append(
      svgEl("rect", {
        x: 4,
        y: 6,
        width: 600,
        height: 96,
        rx: 4,
        fill: memFill,
        stroke: memStroke,
        "stroke-width": 1.2,
        ...(scene.open ? {} : { "stroke-dasharray": "5 4" }),
      }),
      svgEl("text", { x: 18, y: 26, class: "svg-mono", "font-size": 10, fill: "#8c8c84" }, "MEMORY · Volume in RAM"),
      svgEl(
        "text",
        {
          x: 590,
          y: 26,
          "text-anchor": "end",
          class: "svg-mono",
          "font-size": 10,
          fill: scene.powerCut ? "#a63228" : scene.open ? "#216e49" : "#8c8c84",
        },
        scene.powerCut ? "power cut" : scene.open ? ".lock held" : "closed · .lock free",
      ),
    );
    if (!scene.open) {
      svg.append(
        svgEl(
          "text",
          { x: 304, y: 66, "text-anchor": "middle", class: "svg-mono", "font-size": 12, fill: "#8c8c84" },
          scene.powerCut ? "(process killed, memory wiped)" : "(volume closed, memory cleared)",
        ),
      );
      return;
    }
    let x = 18;
    const y = 42;
    for (const item of scene.mem) {
      const label = `${item.k} = "${item.v}"`;
      const w = Math.max(148, label.length * 7.6 + 24);
      const fill = item.pending ? "#fdf5e6" : "#eef7f1";
      const bd = item.pending ? "#e7c98f" : "#a9d5bc";
      const tagColor = item.pending ? "#8f5600" : "#216e49";
      svg.append(
        svgEl("rect", { x, y, width: w, height: 46, rx: 3, fill, stroke: bd, "stroke-width": 1.2 }),
        svgEl("text", { x: x + 12, y: y + 20, class: "svg-mono", "font-size": 12, "font-weight": 600, fill: "#1a1a1a" }, label),
        svgEl("text", { x: x + 12, y: y + 36, class: "svg-mono", "font-size": 9.5, fill: tagColor }, item.pending ? "in RAM only" : "synced to disk"),
      );
      x += w + 12;
    }
  }

  function drawWalDiskBand(svg, scene) {
    svg.append(
      svgEl("rect", { x: 4, y: 148, width: 600, height: 102, rx: 4, fill: "#f6f6f3", stroke: "#d0d0c8", "stroke-width": 1.2 }),
      svgEl("text", { x: 18, y: 168, class: "svg-mono", "font-size": 10, fill: "#8c8c84" }, "DISK · barn_2/wal.cow"),
      svgEl("text", { x: 590, y: 168, "text-anchor": "end", class: "svg-mono", "font-size": 10, fill: "#8c8c84" }, scene.diskMeta),
    );
    if (!scene.hasFrame && !scene.tornTail) {
      svg.append(
        svgEl("text", { x: 304, y: 212, "text-anchor": "middle", class: "svg-mono", "font-size": 11.5, fill: "#8c8c84" }, "(empty, nothing synced yet)"),
      );
      return;
    }
    let fx = 18;
    const fy = 182;
    if (scene.hasFrame) {
      svg.append(
        svgEl("rect", { x: fx, y: fy, width: 186, height: 52, rx: 3, fill: "#ffffff", stroke: "#a9d5bc", "stroke-width": 1.2 }),
        svgEl("text", { x: fx + 12, y: fy + 19, class: "svg-mono", "font-size": 10, fill: "#216e49" }, "Frame #1 · CRC32C ✓"),
        svgEl("text", { x: fx + 12, y: fy + 38, class: "svg-mono", "font-size": 11.5, "font-weight": 600, fill: "#1a1a1a" }, 'eggs = "6"'),
      );
      fx += 198;
    }
    if (scene.tornTail) {
      const g = svgEl("g", { class: scene.trimming ? "trim-away" : "" });
      g.append(
        svgEl("rect", {
          x: fx,
          y: fy,
          width: 176,
          height: 52,
          rx: 3,
          fill: "#fdf0ee",
          stroke: "#e2a59f",
          "stroke-width": 1.2,
          "stroke-dasharray": "4 3",
        }),
        svgEl("text", { x: fx + 12, y: fy + 19, class: "svg-mono", "font-size": 10, fill: "#a63228" }, "torn tail · bad CRC"),
        svgEl("text", { x: fx + 12, y: fy + 38, class: "svg-mono", "font-size": 11, fill: "#a63228" }, "half-written bytes…"),
      );
      svg.append(g);
    }
  }

  function renderWalScene(svg, cap, scene) {
    clearSvg(svg);
    drawWalMemBand(svg, scene);
    svg.append(
      svgEl("line", { x1: 304, y1: 108, x2: 304, y2: 142, stroke: "#d0d0c8", "stroke-width": 1.3 }),
      svgEl(
        "text",
        { x: 318, y: 129, class: "svg-mono", "font-size": 10, fill: scene.channelColor || "#8c8c84" },
        scene.channelText || "vol.sync() ↓  /  reopen ↑",
      ),
    );
    if (scene.flow === "down") {
      svg.append(svgEl("circle", { cx: 304, cy: 118, r: 4.5, fill: "#216e49", class: "glide-down" }));
    } else if (scene.flow === "up") {
      svg.append(svgEl("circle", { cx: 304, cy: 118, r: 4.5, fill: "#1f4e8c", class: "glide-up" }));
    }
    drawWalDiskBand(svg, scene);
    cap.innerHTML = scene.caption;
  }

  function initWalDiagram() {
    const plugBtn = document.getElementById("wal-plug");
    const scenes = [
      {
        open: true,
        mem: [{ k: "eggs", v: "6", pending: true }],
        hasFrame: false,
        diskMeta: "0 bytes",
        caption: 'In <code>durManual</code> mode, <code>vol["eggs"] = "6"</code> lands in RAM right away. Nothing has hit disk yet.',
      },
      {
        open: true,
        mem: [{ k: "eggs", v: "6", pending: false }],
        hasFrame: true,
        flow: "down",
        channelText: "vol.sync() → disk",
        channelColor: "#216e49",
        diskMeta: "1 frame",
        caption: '<code>vol.sync()</code> seals <code>eggs="6"</code> into a checksummed frame in <code>wal.cow</code>.',
      },
      {
        open: true,
        mem: [
          { k: "eggs", v: "6", pending: false },
          { k: "milk", v: "2", pending: true },
        ],
        hasFrame: true,
        diskMeta: "1 frame",
        caption: '<code>vol["milk"] = "2"</code> updates RAM only. <code>wal.cow</code> stays untouched.',
      },
      {
        open: false,
        mem: [],
        hasFrame: true,
        diskMeta: "1 frame",
        caption: "The block fails, so it closes without a flush. Unsynced writes disappear when memory clears.",
      },
      {
        open: true,
        mem: [{ k: "eggs", v: "6", pending: false }],
        hasFrame: true,
        flow: "up",
        channelText: "reopen ← replay",
        channelColor: "#1f4e8c",
        diskMeta: "1 frame",
        caption: 'Reopening replays Frame #1 into RAM: <code>eggs</code> is back; <code>milk</code> is gone.',
      },
    ];
    const ctrl = mountStoryDiagram("wal-tv", {
      svgId: "wal-svg",
      captionId: "wal-caption",
      durations: [5600, 6200, 5600, 5400, 6200],
      onResume: () => {
        if (plugBtn) plugBtn.disabled = false;
      },
      render: (b, { svg, cap }) => renderWalScene(svg, cap, scenes[b]),
    });
    if (!ctrl || !plugBtn) return;
    plugBtn.addEventListener("click", () => {
      ctrl.runInterrupt(
        plugBtn,
        () =>
          renderWalScene(ctrl.svg, ctrl.cap, {
            open: false,
            powerCut: true,
            mem: [],
            hasFrame: true,
            tornTail: true,
            diskMeta: "1 frame + torn tail",
            channelText: "power lost mid-sync",
            channelColor: "#a63228",
            caption: "Power cut mid-write: RAM is wiped and a half-written frame is left at the end of <code>wal.cow</code>.",
          }),
        3400,
        () =>
          renderWalScene(ctrl.svg, ctrl.cap, {
            open: true,
            mem: [{ k: "eggs", v: "6", pending: false }],
            hasFrame: true,
            tornTail: true,
            trimming: true,
            flow: "up",
            channelText: "bad CRC trimmed · replaying",
            channelColor: "#1f4e8c",
            diskMeta: "truncating tail → 1 frame",
            caption: "<code>withVolume</code> catches the bad checksum, trims the torn tail, and restores Frame #1 intact.",
          }),
        5400,
      );
    });
  }

  // --- Chapter 2: Policy & Compaction TV (coalescedFlush vs durSync) ---------

  function drawPolicyDiskBoxes(svg, b, isDurSync) {
    svg.append(
      svgEl("rect", { x: 4, y: 138, width: 356, height: 112, rx: 4, fill: "#f6f6f3", stroke: "#d0d0c8", "stroke-width": 1.2 }),
      svgEl("text", { x: 18, y: 158, class: "svg-mono", "font-size": 10, fill: "#8c8c84" }, "DISK · harvest/wal.cow"),
      svgEl("rect", { x: 372, y: 138, width: 232, height: 112, rx: 4, fill: "#f6f6f3", stroke: "#d0d0c8", "stroke-width": 1.2 }),
      svgEl("text", { x: 386, y: 158, class: "svg-mono", "font-size": 10, fill: "#8c8c84" }, "DISK · harvest/snapshot.cow"),
    );
    if (b === 3) {
      svg.append(
        svgEl("text", { x: 182, y: 204, "text-anchor": "middle", class: "svg-mono", "font-size": 11, fill: "#8c8c84" }, "(0 bytes: truncated clean)"),
        svgEl("rect", { x: 386, y: 172, width: 204, height: 60, rx: 3, fill: "#eef4fb", stroke: "#a8c4e4", "stroke-width": 1.2 }),
        svgEl("text", { x: 398, y: 194, class: "svg-mono", "font-size": 10.5, "font-weight": 600, fill: "#1f4e8c" }, "Live keys only · CRC32C ✓"),
        svgEl("text", { x: 398, y: 214, class: "svg-mono", "font-size": 10, fill: "#5a5a5a" }, "deduplicated full state"),
      );
      return;
    }
    svg.append(svgEl("text", { x: 488, y: 204, "text-anchor": "middle", class: "svg-mono", "font-size": 11, fill: "#8c8c84" }, "(not needed yet)"));
    const frames = isDurSync
      ? b === 0
        ? ["F1: b1", "F2: b2", "F3: b3"]
        : b === 1
          ? ["F1: b1", "F2: b2", "F3: b3", "F4: b4"]
          : ["F1", "F2", "F3", "F4", "F5", "F6"]
      : b === 0
        ? []
        : b === 1
          ? ["Frame #1: b1..b4"]
          : ["Frame #1: b1..b4", "Frame #2: b5..b8"];
    if (frames.length === 0) {
      svg.append(svgEl("text", { x: 182, y: 204, "text-anchor": "middle", class: "svg-mono", "font-size": 11, fill: "#8c8c84" }, "(0 frames so far)"));
      return;
    }
    let fx = 18;
    const fw = frames.length <= 2 ? 156 : frames.length <= 4 ? 76 : 50;
    for (const label of frames) {
      svg.append(
        svgEl("rect", { x: fx, y: 176, width: fw, height: 50, rx: 3, fill: "#ffffff", stroke: "#a9d5bc", "stroke-width": 1.2 }),
        svgEl("text", { x: fx + fw / 2, y: 205, "text-anchor": "middle", class: "svg-mono", "font-size": fw < 70 ? 9.5 : 10.5, fill: "#216e49" }, label),
      );
      fx += fw + 8;
    }
  }

  function initPolicyDiagram() {
    mountStoryDiagram("policy-tv", {
      svgId: "policy-svg",
      captionId: "policy-caption",
      toggleId: "policy-mode",
      durations: [5800, 6200, 5800, 6600],
      render(b, { svg, cap, toggle }) {
        const isDurSync = toggle.checked;
        clearSvg(svg);
        svg.append(
          svgEl("rect", { x: 4, y: 6, width: 600, height: 86, rx: 4, fill: "#ffffff", stroke: "#d0d0c8", "stroke-width": 1.2 }),
          svgEl("text", { x: 18, y: 25, class: "svg-mono", "font-size": 10, fill: "#8c8c84" }, "MEMORY · pending writes in RAM"),
          svgEl("text", { x: 590, y: 25, "text-anchor": "end", class: "svg-mono", "font-size": 10, fill: isDurSync ? "#216e49" : "#8f5600" }, isDurSync ? "durSync (default)" : "coalescedFlush(maxOps = 4)"),
        );
        const ramItems = !isDurSync && b === 0 ? ["b1", "b2", "b3"] : [];
        if (ramItems.length === 0) {
          const msg = isDurSync
            ? "(0 pending: every write synced immediately)"
            : b === 1
              ? "(4th write crossed maxOps = 4: drained to disk)"
              : "(pending buffer empty)";
          svg.append(svgEl("text", { x: 304, y: 61, "text-anchor": "middle", class: "svg-mono", "font-size": 11.5, fill: "#8c8c84" }, msg));
        } else {
          let x = 18;
          for (const k of ramItems) {
            svg.append(
              svgEl("rect", { x, y: 38, width: 112, height: 40, rx: 3, fill: "#fdf5e6", stroke: "#e7c98f", "stroke-width": 1.2 }),
              svgEl("text", { x: x + 12, y: 56, class: "svg-mono", "font-size": 11, "font-weight": 600, fill: "#1a1a1a" }, k),
              svgEl("text", { x: x + 12, y: 71, class: "svg-mono", "font-size": 9.5, fill: "#8f5600" }, "buffered"),
            );
            x += 124;
          }
        }

        const flowing = isDurSync || b >= 1;
        const chText =
          b === 3
            ? "autoCompactWalBytes → snapshot.cow + truncate wal.cow"
            : isDurSync
              ? "sync after every write ↓"
              : b === 1
                ? "maxOps = 4 hit → 1 combined frame ↓"
                : b === 2
                  ? "more frames appended ↓"
                  : "waiting in RAM (0 disk writes yet)";
        svg.append(
          svgEl("line", { x1: 304, y1: 98, x2: 304, y2: 132, stroke: "#d0d0c8", "stroke-width": 1.3 }),
          svgEl("text", { x: 318, y: 119, class: "svg-mono", "font-size": 10, fill: flowing ? "#216e49" : "#8c8c84" }, chText),
        );
        if (flowing) {
          svg.append(svgEl("circle", { cx: 304, cy: 108, r: 4.5, fill: b === 3 ? "#1f4e8c" : "#216e49", class: "glide-down" }));
        }

        drawPolicyDiskBoxes(svg, b, isDurSync);

        const captions = isDurSync
          ? [
              "The default <code>durSync</code> syncs each of the first three baskets in its own checksummed WAL frame before memory changes.",
              "The fourth basket syncs immediately as Frame #4. Zero writes wait in memory.",
              "More updates append more frames until <code>wal.cow</code> crosses the auto-compaction size budget.",
              "Auto-compaction writes one clean <code>snapshot.cow</code> of only live keys and truncates <code>wal.cow</code> to 0 bytes.",
            ]
          : [
              "With <code>coalescedFlush(maxOps = 4)</code>, the first three baskets sit in RAM with zero disk writes yet.",
              "Basket 4 trips <code>maxOps = 4</code> and seals all four writes into one combined frame in <code>wal.cow</code>.",
              "Further batches append frames until <code>wal.cow</code> crosses the <code>autoCompactWalBytes</code> byte budget.",
              "The built-in compaction rewrites only the live keys into <code>snapshot.cow</code> and empties <code>wal.cow</code> back to 0 bytes.",
            ];
        cap.innerHTML = captions[b];
      },
    });
  }

  // --- Chapter 3: Pinned Cursor Scan TV + "Insert plot:02b" button -----------

  function initCursorDiagram() {
    const insBtn = document.getElementById("cursor-insert");
    let inserted = false;
    const ctrl = mountStoryDiagram("cursor-tv", {
      svgId: "cursor-svg",
      captionId: "cursor-caption",
      durations: [5400, 5600, 5600, 6000],
      onBeat(b) {
        if (b === 0) {
          inserted = false;
          if (insBtn) insBtn.disabled = false;
        }
      },
      render(b, { svg, cap }) {
        clearSvg(svg);
        svg.append(
          svgEl("rect", { x: 4, y: 6, width: 600, height: 96, rx: 4, fill: "#ffffff", stroke: "#d0d0c8", "stroke-width": 1.2 }),
          svgEl("text", { x: 18, y: 26, class: "svg-mono", "font-size": 10, fill: "#8c8c84" }, "LIVE B-TREE · accepts new writes immediately"),
        );

        const liveKeys = inserted ? ["plot:01", "plot:02", "plot:02b", "plot:03"] : ["plot:01", "plot:02", "plot:03"];
        let lx = 18;
        for (const k of liveKeys) {
          const isNew = k === "plot:02b";
          svg.append(
            svgEl("rect", {
              x: lx,
              y: 42,
              width: 126,
              height: 44,
              rx: 3,
              fill: isNew ? "#fdf5e6" : "#f6f6f3",
              stroke: isNew ? "#e7c98f" : "#d0d0c8",
              "stroke-width": 1.2,
            }),
            svgEl("text", { x: lx + 63, y: 62, "text-anchor": "middle", class: "svg-mono", "font-size": 11.5, "font-weight": 600, fill: "#1a1a1a" }, k),
            svgEl("text", { x: lx + 63, y: 78, "text-anchor": "middle", class: "svg-mono", "font-size": 9.5, fill: isNew ? "#8f5600" : "#8c8c84" }, isNew ? "added mid-scan" : "live"),
          );
          lx += 138;
        }

        svg.append(
          svgEl("rect", { x: 4, y: 120, width: 600, height: 104, rx: 4, fill: "#eef4fb", stroke: "#a8c4e4", "stroke-width": 1.2 }),
          svgEl("text", { x: 18, y: 140, class: "svg-mono", "font-size": 10, fill: "#1f4e8c" }, 'CURSOR SNAPSHOT · pinned when vol.prefix("plot:") opened'),
        );

        const snapKeys = ["plot:01", "plot:02", "plot:03"];
        let sx = 18;
        snapKeys.forEach((k, idx) => {
          const active = b === idx + 1;
          const visited = b > idx + 1;
          svg.append(
            svgEl("rect", {
              x: sx,
              y: 156,
              width: 126,
              height: 50,
              rx: 3,
              fill: active ? "#ffffff" : visited ? "#eef7f1" : "#f8fbff",
              stroke: active ? "#1f4e8c" : visited ? "#a9d5bc" : "#c5d8ee",
              "stroke-width": active ? 2 : 1.2,
            }),
            svgEl("text", { x: sx + 63, y: 179, "text-anchor": "middle", class: "svg-mono", "font-size": 11.5, "font-weight": 600, fill: "#1a1a1a" }, k),
            svgEl(
              "text",
              { x: sx + 63, y: 196, "text-anchor": "middle", class: "svg-mono", "font-size": 9.5, fill: active ? "#1f4e8c" : visited ? "#216e49" : "#8c8c84" },
              active ? "cursor here" : visited ? "yielded ✓" : "queued",
            ),
          );
          sx += 138;
        });

        if (inserted) {
          cap.innerHTML =
            "<code>plot:02b</code> landed safely in the live B-tree above, while the pinned cursor finishes its sorted walk undisturbed.";
        } else {
          const caps = [
            '<code>vol.prefix("plot:")</code> pins a Copy-on-Write snapshot of the B-tree and queues the three matching keys.',
            "Cursor yields <code>plot:01</code> in sorted byte order.",
            "Cursor advances to <code>plot:02</code>. Click <em>Insert plot:02b</em> to add a live key mid-walk.",
            "Cursor yields <code>plot:03</code> and releases its pinned snapshot automatically on loop exit.",
          ];
          cap.innerHTML = caps[b];
        }
      },
    });
    if (!ctrl || !insBtn) return;
    insBtn.addEventListener("click", () => {
      inserted = true;
      insBtn.disabled = true;
      ctrl.rerender();
    });
  }

  // --- Chapter 4: BlockRef Handles & Generation / Clone CoW TV ---------------

  function drawUnsharedBlockRef(svg, cap, b) {
    const val = b >= 2 ? '"09"' : '"06"';
    const gen = b >= 2 ? 2 : 1;
    const stale = b === 3;
    svg.append(
      svgEl("rect", { x: 18, y: 42, width: 228, height: 46, rx: 3, fill: "#eef7f1", stroke: "#a9d5bc", "stroke-width": 1.2 }),
      svgEl("text", { x: 30, y: 62, class: "svg-mono", "font-size": 11.5, "font-weight": 600, fill: "#1a1a1a" }, 'key "eggs"'),
      svgEl("text", { x: 30, y: 78, class: "svg-mono", "font-size": 9.5, fill: "#216e49" }, `→ Slot #1 (gen ${gen})`),
    );
    if (b >= 1) {
      svg.append(
        svgEl("rect", {
          x: 18,
          y: 112,
          width: 228,
          height: 54,
          rx: 3,
          fill: stale ? "#fdf0ee" : "#eef4fb",
          stroke: stale ? "#e2a59f" : "#a8c4e4",
          "stroke-width": 1.2,
          ...(stale ? { "stroke-dasharray": "4 3" } : {}),
        }),
        svgEl("text", { x: 30, y: 133, class: "svg-mono", "font-size": 11, "font-weight": 600, fill: stale ? "#a63228" : "#1f4e8c" }, "h1 = BlockRef(slot=1, gen=1)"),
        svgEl("text", { x: 30, y: 152, class: "svg-mono", "font-size": 9.5, fill: stale ? "#a63228" : "#5a5a5a" }, stale ? "gen 1 ≠ 2 → cowStaleHandle" : "24-byte bookmark (0 bytes copied)"),
        svgEl("line", { x1: 246, y1: 138, x2: 310, y2: 96, stroke: stale ? "#a63228" : "#1f4e8c", "stroke-width": 1.2, ...(stale ? { "stroke-dasharray": "4 3" } : {}) }),
      );
    }
    svg.append(
      svgEl("line", { x1: 246, y1: 65, x2: 310, y2: 65, stroke: "#216e49", "stroke-width": 1.4 }),
      svgEl("rect", {
        x: 310,
        y: 42,
        width: 280,
        height: 76,
        rx: 3,
        fill: b === 2 ? "#fdf5e6" : "#ffffff",
        stroke: b === 2 ? "#e7c98f" : "#a9d5bc",
        "stroke-width": 1.4,
      }),
      svgEl("text", { x: 324, y: 63, class: "svg-mono", "font-size": 10, fill: b === 2 ? "#8f5600" : "#216e49" }, `Slot #1 · refs = 1 · gen = ${gen}`),
      svgEl("text", { x: 324, y: 86, class: "svg-mono", "font-size": 13, "font-weight": 600, fill: "#1a1a1a" }, `bytes: ${val}`),
      svgEl("text", { x: 324, y: 105, class: "svg-mono", "font-size": 9.5, fill: "#8c8c84" }, b >= 2 ? "mutated in place (0 allocation)" : "unshared 2-byte block"),
    );
    const caps = [
      '<code>vol["eggs"] = "06"</code> allocates Slot #1 with <code>refs = 1</code> and <code>gen = 1</code>.',
      '<code>h1 = vol.lookup("eggs").get()</code> saves a 24-byte bookmark pointing at <code>(slot=1, gen=1)</code>.',
      'Unshared <code>vol.patch("eggs", 0, "09")</code> mutates Slot #1 in place and bumps <code>gen</code> to <code>2</code>.',
      '<code>vol.readString(h1)</code> catches <code>gen 1 ≠ 2</code> and fails cleanly instead of reading mutated bytes.',
    ];
    cap.innerHTML = caps[b];
  }

  function drawSharedBlockRef(svg, cap, b) {
    const cowed = b >= 2;
    svg.append(
      svgEl("rect", { x: 18, y: 40, width: 228, height: 42, rx: 3, fill: "#eef7f1", stroke: "#a9d5bc", "stroke-width": 1.2 }),
      svgEl("text", { x: 30, y: 58, class: "svg-mono", "font-size": 11, "font-weight": 600, fill: "#1a1a1a" }, 'key "eggs"'),
      svgEl("text", { x: 30, y: 73, class: "svg-mono", "font-size": 9.5, fill: "#216e49" }, cowed ? "→ Slot #2 (fresh CoW copy)" : "→ Slot #1 (shared)"),
      svgEl("rect", { x: 18, y: 92, width: 228, height: 42, rx: 3, fill: "#eef7f1", stroke: "#a9d5bc", "stroke-width": 1.2 }),
      svgEl("text", { x: 30, y: 110, class: "svg-mono", "font-size": 11, "font-weight": 600, fill: "#1a1a1a" }, 'key "market:eggs"'),
      svgEl("text", { x: 30, y: 125, class: "svg-mono", "font-size": 9.5, fill: "#216e49" }, "→ Slot #1 (cloned, 0 copy)"),
    );
    if (b >= 1) {
      svg.append(
        svgEl("rect", { x: 18, y: 146, width: 228, height: 50, rx: 3, fill: "#eef4fb", stroke: "#a8c4e4", "stroke-width": 1.2 }),
        svgEl("text", { x: 30, y: 166, class: "svg-mono", "font-size": 11, "font-weight": 600, fill: "#1f4e8c" }, "h2 = BlockRef(slot=1, gen=1)"),
        svgEl("text", { x: 30, y: 184, class: "svg-mono", "font-size": 9.5, fill: b === 3 ? "#216e49" : "#5a5a5a" }, b === 3 ? 'readString(h2) → "09" ✓' : "24-byte bookmark (unpinned)"),
        svgEl("line", { x1: 246, y1: 170, x2: 310, y2: 100, stroke: "#1f4e8c", "stroke-width": 1.2 }),
      );
    }
    svg.append(
      svgEl("line", { x1: 246, y1: 61, x2: 310, y2: cowed ? 166 : 68, stroke: "#216e49", "stroke-width": 1.4 }),
      svgEl("line", { x1: 246, y1: 113, x2: 310, y2: 86, stroke: "#216e49", "stroke-width": 1.3 }),
      svgEl("rect", { x: 310, y: 40, width: 280, height: 74, rx: 3, fill: "#ffffff", stroke: "#a9d5bc", "stroke-width": 1.3 }),
      svgEl("text", { x: 324, y: 60, class: "svg-mono", "font-size": 10, fill: "#216e49" }, `Slot #1 · refs = ${cowed ? 1 : 2} · gen = 1`),
      svgEl("text", { x: 324, y: 82, class: "svg-mono", "font-size": 13, "font-weight": 600, fill: "#1a1a1a" }, 'bytes: "09"'),
      svgEl("text", { x: 324, y: 101, class: "svg-mono", "font-size": 9.5, fill: "#8c8c84" }, cowed ? 'untouched for "market:eggs" & h2' : "shared by both keys (0 bytes copied)"),
    );
    if (cowed) {
      svg.append(
        svgEl("rect", { x: 310, y: 132, width: 280, height: 74, rx: 3, fill: "#fdf5e6", stroke: "#e7c98f", "stroke-width": 1.4 }),
        svgEl("text", { x: 324, y: 152, class: "svg-mono", "font-size": 10, fill: "#8f5600" }, "Slot #2 · refs = 1 · gen = 1"),
        svgEl("text", { x: 324, y: 174, class: "svg-mono", "font-size": 13, "font-weight": 600, fill: "#1a1a1a" }, 'bytes: "11"'),
        svgEl("text", { x: 324, y: 193, class: "svg-mono", "font-size": 9.5, fill: "#8f5600" }, 'new CoW block allocated for "eggs"'),
      );
    }
    const caps = [
      '<code>vol.clone("eggs", "market:eggs")</code> points both keys at Slot #1 (<code>refs = 2</code>) with zero bytes copied.',
      '<code>h2 = vol.lookup("eggs").get()</code> bookmarks <code>(slot=1, gen=1)</code> while both keys share it.',
      'Because <code>refs &gt; 1</code>, <code>vol.patch("eggs", 0, "11")</code> allocates Slot #2 instead of editing Slot #1.',
      '<code>vol.readString(h2)</code> still reads <code>"09"</code>, <code>market:eggs</code> stays <code>"09"</code>, and <code>eggs</code> reads <code>"11"</code>.',
    ];
    cap.innerHTML = caps[b];
  }

  function initBlockRefDiagram() {
    mountStoryDiagram("blockref-tv", {
      svgId: "blockref-svg",
      captionId: "blockref-caption",
      toggleId: "blockref-mode",
      durations: [5600, 5800, 6200, 6200],
      render(b, { svg, cap, toggle }) {
        clearSvg(svg);
        svg.append(
          svgEl("rect", { x: 4, y: 6, width: 256, height: 222, rx: 4, fill: "#ffffff", stroke: "#d0d0c8", "stroke-width": 1.2 }),
          svgEl("text", { x: 18, y: 26, class: "svg-mono", "font-size": 10, fill: "#8c8c84" }, "KEYS & 24-BYTE HANDLE"),
          svgEl("rect", { x: 296, y: 6, width: 308, height: 222, rx: 4, fill: "#f6f6f3", stroke: "#d0d0c8", "stroke-width": 1.2 }),
          svgEl("text", { x: 310, y: 26, class: "svg-mono", "font-size": 10, fill: "#8c8c84" }, "C MEMORY · Value blocks"),
        );
        if (toggle.checked) drawSharedBlockRef(svg, cap, b);
        else drawUnsharedBlockRef(svg, cap, b);
      },
    });
  }

  // --- Chapter 5: Multi-Thread Off-GC Shared Memory TV -----------------------

  function drawSharedMemBand(svg, b, isDurMemory) {
    svg.append(
      svgEl("rect", { x: 4, y: 112, width: 600, height: 132, rx: 4, fill: "#f6f6f3", stroke: "#d0d0c8", "stroke-width": 1.2 }),
      svgEl("text", { x: 18, y: 132, class: "svg-mono", "font-size": 10, fill: "#8c8c84" }, "SHARED OFF-GC C MEMORY · Volume"),
      svgEl(
        "text",
        { x: 590, y: 132, "text-anchor": "end", class: "svg-mono", "font-size": 10, fill: isDurMemory ? "#216e49" : "#8f5600" },
        isDurMemory ? "withMemoryVolume(vol) · durMemory" : "durManual · WAL in RAM",
      ),
    );
    const showNew = b >= 2;
    const showOld = b <= 2;
    if (showOld) {
      svg.append(
        svgEl("rect", {
          x: 18,
          y: 146,
          width: 176,
          height: 50,
          rx: 3,
          fill: b === 2 ? "#eef4fb" : "#eef7f1",
          stroke: b === 2 ? "#a8c4e4" : "#a9d5bc",
          "stroke-width": 1.2,
        }),
        svgEl("text", { x: 30, y: 167, class: "svg-mono", "font-size": 11.5, "font-weight": 600, fill: "#1a1a1a" }, 'eggs = "6"'),
        svgEl("text", { x: 30, y: 184, class: "svg-mono", "font-size": 9.5, fill: b === 2 ? "#1f4e8c" : "#216e49" }, b === 2 ? "pinned by worker snap" : "live block"),
      );
    }
    if (showNew) {
      const nx = showOld ? 206 : 18;
      svg.append(
        svgEl("rect", { x: nx, y: 146, width: 176, height: 50, rx: 3, fill: "#eef7f1", stroke: "#a9d5bc", "stroke-width": 1.3 }),
        svgEl("text", { x: nx + 12, y: 167, class: "svg-mono", "font-size": 11.5, "font-weight": 600, fill: "#1a1a1a" }, 'eggs = "12"'),
        svgEl("text", { x: nx + 12, y: 184, class: "svg-mono", "font-size": 9.5, fill: "#216e49" }, b === 3 ? "live (old block freed)" : "new CoW live block"),
      );
    }
    const ops = isDurMemory ? 0 : b <= 1 ? 1 : 2;
    svg.append(
      svgEl("rect", {
        x: 404,
        y: 146,
        width: 186,
        height: 50,
        rx: 3,
        fill: isDurMemory ? "#eef7f1" : "#fdf5e6",
        stroke: isDurMemory ? "#a9d5bc" : "#e7c98f",
        "stroke-width": 1.2,
      }),
      svgEl("text", { x: 416, y: 167, class: "svg-mono", "font-size": 10.5, "font-weight": 600, fill: isDurMemory ? "#216e49" : "#8f5600" }, `pendingOps: ${ops}`),
      svgEl("text", { x: 416, y: 184, class: "svg-mono", "font-size": 9.5, fill: "#5a5a5a" }, isDurMemory ? "0 WAL buffer growth" : "WAL queued in RAM"),
      svgEl(
        "text",
        { x: 18, y: 226, class: "svg-mono", "font-size": 10, fill: "#5a5a5a" },
        isDurMemory
          ? "Default RAM mode: pure RAM shared heap, zero WAL tracking across 10,000+ overwrites."
          : "durManual RAM mode: WAL buffer stays enabled for sync()/export until flushed.",
      ),
    );
  }

  function initThreadsDiagram() {
    mountStoryDiagram("threads-tv", {
      svgId: "threads-svg",
      captionId: "threads-caption",
      toggleId: "threads-mode",
      durations: [5600, 5800, 6200, 6000],
      render(b, { svg, cap, toggle }) {
        const isDurMemory = !toggle.checked;
        clearSvg(svg);
        const wActive = b === 1 || b === 2;
        svg.append(
          svgEl("rect", { x: 4, y: 6, width: 288, height: 76, rx: 4, fill: "#ffffff", stroke: "#d0d0c8", "stroke-width": 1.2 }),
          svgEl("text", { x: 18, y: 25, class: "svg-mono", "font-size": 10, "font-weight": 600, fill: "#1a1a1a" }, "MAIN THREAD (Nim heap)"),
          svgEl(
            "text",
            { x: 18, y: 47, class: "svg-mono", "font-size": 10.5, fill: "#5a5a5a" },
            b === 0 ? 'vol["eggs"] = "6"' : b === 1 ? "pass (vol, snap) →" : b === 2 ? 'vol["eggs"] = "12"' : 'joinThread(t) · sees "12"',
          ),
          svgEl("text", { x: 18, y: 67, class: "svg-mono", "font-size": 9.5, fill: "#8c8c84" }, b >= 1 ? "handle copy + SnapId (0 GC sharing)" : "owns volume handle"),
          svgEl("rect", {
            x: 316,
            y: 6,
            width: 288,
            height: 76,
            rx: 4,
            fill: wActive ? "#eef4fb" : "#fafaf8",
            stroke: wActive ? "#a8c4e4" : "#e6e6e1",
            "stroke-width": 1.2,
            ...(wActive ? {} : { "stroke-dasharray": "4 3" }),
          }),
          svgEl("text", { x: 330, y: 25, class: "svg-mono", "font-size": 10, "font-weight": 600, fill: wActive ? "#1f4e8c" : "#8c8c84" }, "WORKER THREAD ({.thread.})"),
          svgEl(
            "text",
            { x: 330, y: 47, class: "svg-mono", "font-size": 10.5, fill: wActive ? "#1a1a1a" : "#8c8c84" },
            b === 0 ? "(not spawned yet)" : b === 1 ? "job.vol (own handle copy)" : b === 2 ? 'vol[job.snap, "eggs"] → "6"' : "(joined · snap released)",
          ),
          svgEl("text", { x: 330, y: 67, class: "svg-mono", "font-size": 9.5, fill: wActive ? "#1f4e8c" : "#8c8c84" }, wActive ? "reads frozen snap concurrently" : "separate thread-local GC heap"),
          svgEl("line", { x1: 148, y1: 82, x2: 148, y2: 112, stroke: "#216e49", "stroke-width": 1.4 }),
        );
        if (wActive) {
          svg.append(svgEl("line", { x1: 460, y1: 82, x2: 460, y2: 112, stroke: "#1f4e8c", "stroke-width": 1.4 }));
        }
        drawSharedMemBand(svg, b, isDurMemory);
        const caps = isDurMemory
          ? [
              'Main writes <code>eggs = "6"</code> in shared C memory. With the default <code>withMemoryVolume</code>, <code>pendingOps</code> stays <code>0</code>.',
              "Main pins <code>snap</code> and passes <code>(vol, snap)</code> to the worker: a handle copy and a plain value, with zero heap copies.",
              'Main writes <code>"12"</code> into a new CoW block while the worker reads <code>"6"</code> from <code>snap</code> concurrently; <code>pendingOps</code> is still <code>0</code>.',
              'Worker joins, <code>snap</code> releases, the old <code>"6"</code> block frees cleanly, and zero WAL entries ever accumulated.',
            ]
          : [
              'Main writes <code>eggs = "6"</code> in off-GC C memory. A <code>durManual</code> RAM volume queues 1 pending WAL op.',
              "Main pins <code>snap</code> and hands <code>(vol, snap)</code> to the worker thread, whose handle copy reads the same volume.",
              'Main writes <code>"12"</code> beside the pinned <code>"6"</code> block while the worker reads <code>"6"</code> with zero GC contention.',
              'After <code>joinThread(t)</code>, <code>withSnapshot</code> releases <code>snap</code> and frees the old <code>"6"</code> block.',
            ];
        cap.innerHTML = caps[b];
      },
    });
  }

  // --- Chapter 6: ZigZag Leapfrog TV (Leapfrog vs Scan every row) ------------

  function initZigZagDiagram() {
    const rowA = ["p1", "p3", "p4"];
    const rowB = ["p1", "p2", "p4"];

    function drawRow(svg, y, label, keys, hiIdx, skippedIdxs, matchedIdxs) {
      svg.append(
        svgEl("rect", { x: 4, y, width: 600, height: 84, rx: 4, fill: "#ffffff", stroke: "#d0d0c8", "stroke-width": 1.2 }),
        svgEl("text", { x: 18, y: y + 20, class: "svg-mono", "font-size": 10, fill: "#8c8c84" }, label),
      );
      let x = 18;
      keys.forEach((k, i) => {
        const isMatch = matchedIdxs.includes(i);
        const isHi = hiIdx === i;
        const isSkip = skippedIdxs.includes(i);
        const fill = isMatch ? "#eef7f1" : isHi ? "#eef4fb" : isSkip ? "#fafaf8" : "#f6f6f3";
        const bd = isMatch ? "#216e49" : isHi ? "#1f4e8c" : "#d0d0c8";
        svg.append(
          svgEl("rect", {
            x,
            y: y + 32,
            width: 112,
            height: 38,
            rx: 3,
            fill,
            stroke: bd,
            "stroke-width": isHi || isMatch ? 1.8 : 1.1,
            ...(isSkip ? { "stroke-dasharray": "4 3" } : {}),
          }),
          svgEl("text", { x: x + 56, y: y + 55, "text-anchor": "middle", class: "svg-mono", "font-size": 12, "font-weight": 600, fill: isSkip ? "#8c8c84" : "#1a1a1a" }, k),
        );
        x += 132;
      });
    }

    mountStoryDiagram("zigzag-tv", {
      svgId: "zigzag-svg",
      captionId: "zigzag-caption",
      toggleId: "zigzag-mode",
      durations: [5600, 5800, 5800, 6200],
      render(b, { svg, cap, toggle }) {
        clearSvg(svg);
        if (toggle.checked) {
          const states = [
            { hiA: 0, hiB: 0, matchA: [0], matchB: [0] },
            { hiA: -1, hiB: 1, matchA: [0], matchB: [0] },
            { hiA: 1, hiB: -1, matchA: [0], matchB: [0] },
            { hiA: 2, hiB: 2, matchA: [0, 2], matchB: [0, 2] },
          ];
          const st = states[b];
          drawRow(svg, 6, 'INDEX 1 · by_valley = "north"', rowA, st.hiA, [], st.matchA);
          drawRow(svg, 104, 'INDEX 2 · by_crop = "apples"', rowB, st.hiB, [], st.matchB);
          svg.append(
            svgEl("text", { x: 18, y: 218, class: "svg-mono", "font-size": 11, fill: "#8f5600" }, "Linear scan checks every non-matching entry (p2, p3) one by one."),
          );
          const caps = [
            "Linear scan reads <code>p1</code> from both lists and records a match.",
            "Linear scan checks <code>p2</code> even though <code>p2</code> is missing from the north valley.",
            "Linear scan checks <code>p3</code> even though <code>p3</code> grows oats instead of apples.",
            "Finally reaches <code>p4</code>. On large indexes, scanning every entry wastes thousands of steps.",
          ];
          cap.innerHTML = caps[b];
          return;
        }
        const states = [
          { a: 0, b: 0, skipA: [], skipB: [], matchA: [0], matchB: [0], note: "Both cursors align on p1 → emit p1" },
          { a: 1, b: 1, skipA: [], skipB: [], matchA: [0], matchB: [0], note: "Cursor 1 at p3 > Cursor 2 at p2 → seek Cursor 2 to >= p3" },
          { a: 2, b: 2, skipA: [1], skipB: [1], matchA: [0], matchB: [0], note: "Cursor 2 lands on p4 → seek Cursor 1 to >= p4 (p2, p3 never decoded)" },
          { a: 2, b: 2, skipA: [1], skipB: [1], matchA: [0, 2], matchB: [0, 2], note: "Both cursors align on p4 → emit p4 and stop" },
        ];
        const st = states[b];
        drawRow(svg, 6, 'INDEX 1 · by_valley = "north"', rowA, st.a, st.skipA, st.matchA);
        drawRow(svg, 104, 'INDEX 2 · by_crop = "apples"', rowB, st.b, st.skipB, st.matchB);
        svg.append(svgEl("text", { x: 18, y: 218, class: "svg-mono", "font-size": 11, fill: "#216e49" }, st.note));
        const caps = [
          "Both sorted cursors start on <code>p1</code>. Equal keys match immediately: emit <code>p1</code>.",
          "Both cursors advance: Index 1 lands on <code>p3</code> and Index 2 on <code>p2</code>, so Index 2 seeks to <code>&gt;= p3</code>.",
          "Index 2 lands on <code>p4</code> and Index 1 seeks to <code>p4</code>; neither <code>p2</code> nor <code>p3</code> is decoded.",
          "Both cursors meet on <code>p4</code> and emit <code>p4</code>. On larger indexes, whole runs between keys are jumped in O(log N) seeks.",
        ];
        cap.innerHTML = caps[b];
      },
    });
  }

  // --- Chapter 7: Zone map + Bloom Pruning & Cold pread TV -------------------

  function initZoneMapDiagram() {
    const shelves = [
      { year: 2022, crop: "apples", file: "seg_…07e6.dat" },
      { year: 2023, crop: "oats", file: "seg_…07e7.dat" },
      { year: 2024, crop: "apples", file: "seg_…07e8.dat" },
    ];
    mountStoryDiagram("zonemap-tv", {
      svgId: "zonemap-svg",
      captionId: "zonemap-caption",
      toggleId: "zonemap-mode",
      durations: [5400, 5800, 5800, 6200],
      render(b, { svg, cap, toggle }) {
        const q23 = toggle.checked;
        const targetYear = q23 ? 2023 : 2024;
        const targetCrop = q23 ? "oats" : "apples";
        const targetHex = q23 ? "seg_…07e7.dat" : "seg_…07e8.dat";
        const targetRow = q23 ? "Oct 12: Oats 55" : "Oct 14: Apples 42";
        clearSvg(svg);

        svg.append(
          svgEl("rect", { x: 4, y: 6, width: 600, height: 102, rx: 4, fill: "#ffffff", stroke: "#d0d0c8", "stroke-width": 1.2 }),
          svgEl("text", { x: 18, y: 25, class: "svg-mono", "font-size": 10, fill: "#8c8c84" }, "MEMORY · Zone maps & Bloom filters (0 disk I/O)"),
          svgEl("text", { x: 590, y: 25, "text-anchor": "end", class: "svg-mono", "font-size": 10, fill: "#1f4e8c" }, `query: year=${targetYear}, crop="${targetCrop}"`),
        );

        shelves.forEach((sh, i) => {
          const x = 18 + i * 194;
          const match = sh.year === targetYear;
          const checked = b >= 1;
          const pruned = checked && !match;
          const fill = !checked ? "#f6f6f3" : match ? "#eef7f1" : "#fafaf8";
          const bd = !checked ? "#d0d0c8" : match ? "#216e49" : "#e2a59f";
          svg.append(
            svgEl("rect", {
              x,
              y: 38,
              width: 180,
              height: 56,
              rx: 3,
              fill,
              stroke: bd,
              "stroke-width": match && checked ? 1.6 : 1.1,
              ...(pruned ? { "stroke-dasharray": "4 3" } : {}),
            }),
            svgEl("text", { x: x + 12, y: 58, class: "svg-mono", "font-size": 11, "font-weight": 600, fill: pruned ? "#8c8c84" : "#1a1a1a" }, `${sh.year} · "${sh.crop}"`),
            svgEl(
              "text",
              { x: x + 12, y: 78, class: "svg-mono", "font-size": 9.5, fill: !checked ? "#8c8c84" : match ? "#216e49" : "#a63228" },
              !checked ? "min/max + Bloom" : match ? "survives prune ✓" : sh.year !== targetYear && sh.crop !== targetCrop ? "skip (year & Bloom)" : "skip (year range)",
            ),
          );
        });

        svg.append(
          svgEl("rect", { x: 4, y: 126, width: 600, height: 112, rx: 4, fill: "#f6f6f3", stroke: "#d0d0c8", "stroke-width": 1.2 }),
          svgEl("text", { x: 18, y: 146, class: "svg-mono", "font-size": 10, fill: "#8c8c84" }, "DISK · shelves/*.dat (OS page cache via pread)"),
        );

        shelves.forEach((sh, i) => {
          const x = 18 + i * 194;
          const match = sh.year === targetYear;
          const activeRead = match && b >= 2;
          if (activeRead) {
            svg.append(svgEl("line", { x1: x + 90, y1: 108, x2: x + 90, y2: 160, stroke: "#1f4e8c", "stroke-width": 1.5 }));
            if (b === 2) {
              svg.append(svgEl("circle", { cx: x + 90, cy: 118, r: 4.2, fill: "#1f4e8c", class: "glide-down" }));
            }
          }
          svg.append(
            svgEl("rect", {
              x,
              y: 160,
              width: 180,
              height: 62,
              rx: 3,
              fill: activeRead ? "#eef4fb" : "#ffffff",
              stroke: activeRead ? "#1f4e8c" : "#d8d8d0",
              "stroke-width": activeRead ? 1.6 : 1.1,
            }),
            svgEl("text", { x: x + 12, y: 180, class: "svg-mono", "font-size": 10.5, "font-weight": 600, fill: activeRead ? "#1f4e8c" : "#8c8c84" }, sh.file),
            svgEl(
              "text",
              { x: x + 12, y: 202, class: "svg-mono", "font-size": 9.5, fill: activeRead ? "#1a1a1a" : "#9a9a92" },
              activeRead ? (b === 3 ? targetRow : "pread(offset) …") : "untouched on disk",
            ),
          );
        });

        const caps = [
          `Query asks for year <code>${targetYear}</code> and crop <code>"${targetCrop}"</code>. All three segment files stay closed on disk.`,
          `<code>pruneSegments</code> checks min/max ranges and Bloom filters in RAM, pruning the other two shelves and returning <code>@[${targetYear}]</code>.`,
          `Only <code>${targetHex}</code> receives an OS <code>pread</code> call at the record's exact byte offset.`,
          `Returns <code>"${targetRow}"</code>; the two pruned segments never caused a single disk read.`,
        ];
        cap.innerHTML = caps[b];
      },
    });
  }

  // --- Chapter 8: Zero-Copy Staged Writes TV (alloc -> link vs release) ------

  function initStagingDiagram() {
    mountStoryDiagram("staging-tv", {
      svgId: "staging-svg",
      captionId: "staging-caption",
      toggleId: "staging-mode",
      durations: [5400, 5800, 6000, 6000],
      render(b, { svg, cap, toggle }) {
        const bad = toggle.checked;
        clearSvg(svg);
        const freed = bad && b >= 2;
        const promoted = !bad && b >= 2;

        svg.append(
          svgEl("rect", { x: 4, y: 6, width: 274, height: 196, rx: 4, fill: "#ffffff", stroke: "#d0d0c8", "stroke-width": 1.2 }),
          svgEl("text", { x: 18, y: 26, class: "svg-mono", "font-size": 10, fill: "#8c8c84" }, "SCRATCH AREA · vol.alloc()"),
        );

        if (freed) {
          svg.append(
            svgEl("rect", { x: 18, y: 54, width: 246, height: 68, rx: 3, fill: "#fdf0ee", stroke: "#e2a59f", "stroke-width": 1.2, "stroke-dasharray": "4 3" }),
            svgEl("text", { x: 30, y: 80, class: "svg-mono", "font-size": 11, fill: "#a63228" }, "vol.release(bad)"),
            svgEl("text", { x: 30, y: 102, class: "svg-mono", "font-size": 9.5, fill: "#a63228" }, "slot freed cleanly · 0 leaks"),
          );
        } else {
          svg.append(
            svgEl("rect", {
              x: 18,
              y: 54,
              width: 246,
              height: 68,
              rx: 3,
              fill: promoted ? "#eef7f1" : bad && b === 1 ? "#fdf0ee" : "#fdf5e6",
              stroke: promoted ? "#a9d5bc" : bad && b === 1 ? "#e2a59f" : "#e7c98f",
              "stroke-width": 1.3,
            }),
            svgEl("text", { x: 30, y: 76, class: "svg-mono", "font-size": 10, fill: promoted ? "#216e49" : bad && b === 1 ? "#a63228" : "#8f5600" }, bad ? "handle: bad (BlockRef)" : "handle: good (BlockRef)"),
            svgEl("text", { x: 30, y: 98, class: "svg-mono", "font-size": 11.5, "font-weight": 600, fill: "#1a1a1a" }, bad ? '"milk: 400C"' : '"milk: 4C"'),
            svgEl(
              "text",
              { x: 30, y: 114, class: "svg-mono", "font-size": 9, fill: "#8c8c84" },
              b === 0 ? "allocated in C memory" : b === 1 ? (bad ? "readView check failed ✗" : "readView check passed ✓") : "owned by key (0 bytes copied)",
            ),
          );
        }

        svg.append(
          svgEl("text", { x: 18, y: 158, class: "svg-mono", "font-size": 9.5, fill: "#8c8c84" }, promoted ? "scratch pin released by link()" : "invisible to readers & WAL"),
          svgEl("rect", { x: 330, y: 6, width: 274, height: 196, rx: 4, fill: "#f6f6f3", stroke: "#d0d0c8", "stroke-width": 1.2 }),
          svgEl("text", { x: 344, y: 26, class: "svg-mono", "font-size": 10, fill: "#8c8c84" }, "LIVE VOLUME MAP & WAL"),
        );

        if (promoted) {
          svg.append(
            svgEl("line", { x1: 278, y1: 88, x2: 344, y2: 88, stroke: "#216e49", "stroke-width": 1.6 }),
            svgEl("text", { x: 304, y: 78, "text-anchor": "middle", class: "svg-mono", "font-size": 9.5, fill: "#216e49" }, "link()"),
            svgEl("rect", { x: 344, y: 54, width: 246, height: 68, rx: 3, fill: "#eef7f1", stroke: "#a9d5bc", "stroke-width": 1.3 }),
            svgEl("text", { x: 356, y: 78, class: "svg-mono", "font-size": 11, "font-weight": 600, fill: "#1a1a1a" }, "delivery:1 → good"),
            svgEl("text", { x: 356, y: 98, class: "svg-mono", "font-size": 9.5, fill: "#216e49" }, "pointer promoted · 0 copy"),
            svgEl("text", { x: 356, y: 114, class: "svg-mono", "font-size": 9, fill: "#5a5a5a" }, "WAL Put queued for next sync"),
            svgEl("text", { x: 344, y: 158, class: "svg-mono", "font-size": 10, fill: "#216e49" }, "live keys: 1"),
          );
        } else {
          svg.append(
            svgEl("text", { x: 467, y: 92, "text-anchor": "middle", class: "svg-mono", "font-size": 11, fill: "#8c8c84" }, "(empty · 0 live keys)"),
            svgEl("text", { x: 344, y: 158, class: "svg-mono", "font-size": 10, fill: "#8c8c84" }, "WAL untouched"),
          );
        }

        const caps = bad
          ? [
              '<code>vol.alloc("milk: 400C")</code> writes incoming bytes into a private C-memory scratch slot.',
              "<code>readView</code> inspects the bytes in place and rejects the impossible reading before any reader sees it.",
              "<code>vol.release(bad)</code> frees the scratch slot immediately.",
              "The live map still has <code>0</code> keys and <code>wal.cow</code> was never touched.",
            ]
          : [
              '<code>vol.alloc("milk: 4C")</code> allocates a scratch block directly in C memory with zero WAL writes.',
              "<code>readView</code> inspects and validates the bytes in place while the live map stays untouched.",
              '<code>vol.link(good, "delivery:1")</code> promotes the block into the live map with zero byte copy.',
              "<code>delivery:1</code> is now visible to readers, the scratch pin is released, and the WAL entry is queued.",
            ];
        cap.innerHTML = caps[b];
      },
    });
  }

  // --- Chapter 10: Two-Ridge Replication TV + "Cut link & compact" button ----

  function renderReplScene(svg, cap, scene) {
    clearSvg(svg);
    svg.append(
      svgEl("rect", { x: 4, y: 12, width: 244, height: 184, rx: 4, fill: "#ffffff", stroke: "#d0d0c8", "stroke-width": 1.2 }),
      svgEl("text", { x: 18, y: 34, class: "svg-mono", "font-size": 10.5, "font-weight": 600, fill: "#1a1a1a" }, "CLARA'S BARN (leader)"),
      svgEl("text", { x: 18, y: 54, class: "svg-mono", "font-size": 10, fill: "#8c8c84" }, scene.claraSeq),
      svgEl("rect", { x: 18, y: 70, width: 216, height: 48, rx: 3, fill: "#eef7f1", stroke: "#a9d5bc", "stroke-width": 1.2 }),
      svgEl("text", { x: 30, y: 98, class: "svg-mono", "font-size": 12, "font-weight": 600, fill: "#1a1a1a" }, scene.claraVal),
      svgEl("text", { x: 18, y: 146, class: "svg-mono", "font-size": 10, fill: "#5a5a5a" }, scene.claraLog),
      svgEl("text", { x: 18, y: 168, class: "svg-mono", "font-size": 9.5, fill: "#8c8c84" }, scene.claraSub),

      svgEl("rect", { x: 360, y: 12, width: 244, height: 184, rx: 4, fill: "#ffffff", stroke: "#d0d0c8", "stroke-width": 1.2 }),
      svgEl("text", { x: 374, y: 34, class: "svg-mono", "font-size": 10.5, "font-weight": 600, fill: "#1a1a1a" }, "SOFIA'S RIDGE (follower)"),
      svgEl("text", { x: 374, y: 54, class: "svg-mono", "font-size": 10, fill: "#8c8c84" }, scene.sofiaSeq),
      svgEl("rect", {
        x: 374,
        y: 70,
        width: 216,
        height: 48,
        rx: 3,
        fill: scene.sofiaSync ? "#eef7f1" : "#fdf5e6",
        stroke: scene.sofiaSync ? "#a9d5bc" : "#e7c98f",
        "stroke-width": 1.2,
      }),
      svgEl("text", { x: 386, y: 98, class: "svg-mono", "font-size": 12, "font-weight": 600, fill: "#1a1a1a" }, scene.sofiaVal),
      svgEl("text", { x: 374, y: 146, class: "svg-mono", "font-size": 10, fill: "#5a5a5a" }, scene.sofiaNote),

      svgEl("line", {
        x1: 254,
        y1: 102,
        x2: 354,
        y2: 102,
        stroke: scene.broken ? "#a63228" : "#216e49",
        "stroke-width": 1.6,
        ...(scene.broken ? { "stroke-dasharray": "5 4" } : {}),
      }),
      svgEl(
        "text",
        { x: 304, y: 88, "text-anchor": "middle", class: "svg-mono", "font-size": 10, fill: scene.broken ? "#a63228" : scene.snapFlow ? "#1f4e8c" : "#216e49" },
        scene.linkLabel,
      ),
      svgEl("text", { x: 304, y: 124, "text-anchor": "middle", class: "svg-mono", "font-size": 9.5, fill: "#8c8c84" }, scene.linkSub || ""),
    );
    cap.innerHTML = scene.caption;
  }

  function initReplDiagram() {
    const cutBtn = document.getElementById("repl-cut");
    const scenes = [
      {
        claraSeq: "seq #1",
        claraVal: 'eggs = "6"',
        claraLog: "wal.cow: [Frame #1]",
        claraSub: "CRC32C verified",
        sofiaSeq: "seq #0",
        sofiaVal: "(empty)",
        sofiaSync: false,
        sofiaNote: "waiting for frames",
        linkLabel: "idle",
        caption: 'Clara writes <code>eggs = "6"</code> and syncs Frame #1.',
      },
      {
        claraSeq: "seq #1",
        claraVal: 'eggs = "6"',
        claraLog: "wal.cow: [Frame #1]",
        claraSub: "exported sinceSeq=0",
        sofiaSeq: "seq #1",
        sofiaVal: 'eggs = "6"',
        sofiaSync: true,
        sofiaNote: "applyFrames() ✓",
        linkLabel: "Frame #1 →",
        caption: "<code>exportFrames(sinceSeq = 0)</code> ships Frame #1 across the ridge; Sofia applies it cleanly.",
      },
      {
        claraSeq: "seq #2",
        claraVal: 'eggs = "12"',
        claraLog: "wal.cow: [F1, F2]",
        claraSub: "new frame ready",
        sofiaSeq: "seq #1",
        sofiaVal: 'eggs = "6"',
        sofiaSync: false,
        sofiaNote: "1 frame behind",
        linkLabel: "queued",
        caption: 'Clara updates <code>eggs = "12"</code> and syncs Frame #2.',
      },
      {
        claraSeq: "seq #2",
        claraVal: 'eggs = "12"',
        claraLog: "wal.cow: [F1, F2]",
        claraSub: "exported sinceSeq=1",
        sofiaSeq: "seq #2",
        sofiaVal: 'eggs = "12"',
        sofiaSync: true,
        sofiaNote: "caught up ✓",
        linkLabel: "Frame #2 →",
        caption: "Only the new tail (Frame #2) ships over the wire. Both farms match at <code>seq #2</code>.",
      },
    ];
    const ctrl = mountStoryDiagram("repl-tv", {
      svgId: "repl-svg",
      captionId: "repl-caption",
      durations: [5600, 5800, 5600, 6200],
      onResume: () => {
        if (cutBtn) cutBtn.disabled = false;
      },
      render: (b, { svg, cap }) => renderReplScene(svg, cap, scenes[b]),
    });
    if (!ctrl || !cutBtn) return;
    cutBtn.addEventListener("click", () => {
      ctrl.runInterrupt(
        cutBtn,
        () =>
          renderReplScene(ctrl.svg, ctrl.cap, {
            claraSeq: "seq #2 · compacted",
            claraVal: 'eggs = "12"',
            claraLog: "snapshot.cow (seq #2)",
            claraSub: "wal.cow truncated",
            sofiaSeq: "seq #1 · offline",
            sofiaVal: 'eggs = "6"',
            sofiaSync: false,
            sofiaNote: "missed Frame #2",
            broken: true,
            linkLabel: "cowSeqGap",
            linkSub: "Frame #2 compacted away",
            caption: "Link cut while Clara compacted <code>wal.cow</code>. Reconnecting returns <code>cowSeqGap</code> instead of skipping frames.",
          }),
        3800,
        () =>
          renderReplScene(ctrl.svg, ctrl.cap, {
            claraSeq: "seq #2 · compacted",
            claraVal: 'eggs = "12"',
            claraLog: "exportSnapshot()",
            claraSub: "full verified state",
            sofiaSeq: "seq #2 · synced",
            sofiaVal: 'eggs = "12"',
            sofiaSync: true,
            sofiaNote: "applySnapshot() ✓",
            snapFlow: true,
            linkLabel: "snapshot →",
            linkSub: "resumes normal frames",
            caption: "<code>exportSnapshot()</code> and <code>applySnapshot()</code> bring Sofia straight to <code>seq #2</code> cleanly.",
          }),
        5400,
      );
    });
  }

  initWalDiagram();
  initPolicyDiagram();
  initCursorDiagram();
  initBlockRefDiagram();
  initThreadsDiagram();
  initZigZagDiagram();
  initZoneMapDiagram();
  initStagingDiagram();
  initReplDiagram();
})();
