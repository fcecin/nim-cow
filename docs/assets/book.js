(() => {
  "use strict";

  function initKeyboardNav() {
    document.addEventListener("keydown", (e) => {
      if (e.metaKey || e.ctrlKey || e.altKey || e.shiftKey) return;
      const tag = (e.target && e.target.tagName) || "";
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (e.key === "ArrowLeft") {
        const prev = document.querySelector('link[rel="prev"]');
        if (prev && prev.href) window.location.href = prev.href;
      } else if (e.key === "ArrowRight") {
        const next = document.querySelector('link[rel="next"]');
        if (next && next.href) window.location.href = next.href;
      }
    });
  }

  function initCopyButtons(main) {
    // Quiet copy button on code blocks (excluding terminal output blocks)
    for (const pre of main.querySelectorAll("pre:not(.output)")) {
      const code = pre.querySelector("code");
      if (!code) continue;
      const wrap = document.createElement("div");
      wrap.className = "code-wrap";
      pre.parentNode.insertBefore(wrap, pre);
      wrap.append(pre);
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "copy-btn";
      btn.textContent = "Copy";
      btn.setAttribute("aria-label", "Copy code");
      btn.addEventListener("click", () => {
        const text = code.textContent || "";
        const done = () => {
          btn.textContent = "Copied";
          btn.classList.add("is-copied");
          setTimeout(() => {
            btn.textContent = "Copy";
            btn.classList.remove("is-copied");
          }, 1400);
        };
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(done).catch(() => {});
        }
      });
      wrap.append(btn);
    }
  }

  function initSectionAnchors(headings) {
    // Quiet hover section anchors on every chapter section & subsection
    for (const h of headings) {
      const a = document.createElement("a");
      a.className = "sec-anchor";
      a.href = "#" + h.id;
      a.setAttribute("aria-label", "Link to " + h.textContent.trim());
      a.textContent = "#";
      h.prepend(a);
    }
  }

  function makeArrow(dir, href, titleText) {
    const glyph = dir === "prev" ? "‹" : "›";
    const prefix = dir === "prev" ? "Previous: " : "Next: ";
    if (href) {
      const a = document.createElement("a");
      a.className = "rail-arrow";
      a.href = href;
      a.title = prefix + titleText;
      a.setAttribute("aria-label", prefix + titleText);
      a.textContent = glyph;
      return a;
    }
    const span = document.createElement("span");
    span.className = "rail-arrow is-disabled";
    span.setAttribute("aria-disabled", "true");
    span.textContent = glyph;
    return span;
  }

  function makeSep(extraClass) {
    const s = document.createElement("span");
    s.className = extraClass ? "top-nav-sep " + extraClass : "top-nav-sep";
    s.setAttribute("aria-hidden", "true");
    s.textContent = "·";
    return s;
  }

  function makeContentsItem(isContents) {
    if (isContents) {
      const s = document.createElement("span");
      s.className = "is-current";
      s.setAttribute("aria-current", "page");
      s.textContent = "Contents";
      return s;
    }
    const a = document.createElement("a");
    a.href = "contents.html";
    a.textContent = "Contents";
    return a;
  }

  function initOutlineRail(ctx) {
    // 1. Wide-margin floating outline rail (>= 1180px) on ALL 14 pages
    const rail = document.createElement("aside");
    rail.className = "page-rail";
    rail.setAttribute("aria-label", ctx.spyTargets.length > 0 ? "On this page" : "Book navigation");

    const head = document.createElement("div");
    head.className = "page-rail-head";
    const headLabel = document.createElement("span");
    headLabel.textContent = ctx.spyTargets.length > 0 ? ctx.pageLabel : "Book";
    const railPct = document.createElement("span");
    railPct.className = "page-rail-pct";
    railPct.textContent = "0%";
    head.append(headLabel, railPct);

    const track = document.createElement("div");
    track.className = "page-rail-track";
    const railFill = document.createElement("div");
    railFill.className = "page-rail-fill";
    const railIndicator = document.createElement("div");
    railIndicator.className = "page-rail-indicator";

    const list = document.createElement("ul");
    list.className = "page-rail-list";

    const railLinks = [];
    let staticActiveIdx = -1;

    if (ctx.spyTargets.length > 0) {
      for (const t of ctx.spyTargets) {
        const li = document.createElement("li");
        if (t.isSub) li.className = "is-sub";
        const a = document.createElement("a");
        a.href = "#" + t.el.id;
        a.textContent = t.label;
        li.append(a);
        list.append(li);
        railLinks.push({ h: t.el, a });
      }
    } else {
      // Book-level overview for Intro and Epilogue bookends
      const bookStops = [
        { label: "Introduction", href: "index.html", active: ctx.isIntro },
        { label: "Part I · Basics", href: "ch1-getting-started.html", active: false },
        { label: "Part II · Concurrency & archives", href: "ch4-snapshots.html", active: false },
        { label: "Part III · Systems & production", href: "ch8-binary.html", active: false },
        { label: "Epilogue", href: "epilogue.html", active: ctx.isEpilogue },
      ];
      bookStops.forEach((stop, idx) => {
        const li = document.createElement("li");
        const a = document.createElement("a");
        a.href = stop.href;
        a.textContent = stop.label;
        if (stop.active) {
          a.setAttribute("aria-current", "page");
          staticActiveIdx = idx;
        }
        li.append(a);
        list.append(li);
        railLinks.push({ h: null, a });
      });
    }

    track.append(railFill, railIndicator, list);

    const foot = document.createElement("div");
    foot.className = "page-rail-foot";

    const arrows = document.createElement("span");
    arrows.className = "page-rail-arrows";
    arrows.append(
      makeArrow("prev", ctx.prevHref, ctx.prevTitleText),
      makeArrow("next", ctx.nextHref, ctx.nextTitleText),
    );

    const railTopLink = document.createElement("a");
    railTopLink.className = "page-rail-top";
    railTopLink.href = "#";
    railTopLink.textContent = "↑ Top";
    railTopLink.addEventListener("click", (e) => {
      e.preventDefault();
      window.scrollTo({ top: 0 });
    });

    foot.append(
      arrows,
      makeSep(),
      makeContentsItem(ctx.isContents),
      makeSep("page-rail-top"),
      railTopLink,
    );
    rail.append(head, track, foot);
    document.body.append(rail);

    // 2. Narrow-viewport inline section strip (above first h2, when 2+ sections, visible < 1180px)
    if (ctx.h2s.length >= 2) {
      const inlineToc = document.createElement("nav");
      inlineToc.className = "inline-toc";
      inlineToc.setAttribute("aria-label", "Sections in this chapter");
      const inlineLabel = document.createElement("span");
      inlineLabel.className = "inline-toc-label";
      inlineLabel.textContent = "In this chapter";
      const inlineLinks = document.createElement("div");
      inlineLinks.className = "inline-toc-links";
      ctx.h2s.forEach((h, i) => {
        if (i > 0) inlineLinks.append(document.createTextNode(" · "));
        const a = document.createElement("a");
        a.href = "#" + h.id;
        a.textContent = h.textContent.replace(/^#/, "").trim();
        inlineLinks.append(a);
      });
      inlineToc.append(inlineLabel, inlineLinks);
      ctx.h2s[0].parentNode.insertBefore(inlineToc, ctx.h2s[0]);
    }

    return { rail, railLinks, staticActiveIdx, railIndicator, railFill, railPct, railTopLink };
  }

  function initScrollCrumb(ctx, railLinks) {
    // 3. Narrow-viewport live breadcrumb + jump popover (< 1180px, shown once scrolled) on ALL 14 pages
    const crumb = document.createElement("div");
    crumb.className = "scroll-crumb";
    crumb.setAttribute("aria-label", "Current section");

    const inner = document.createElement("div");
    inner.className = "scroll-crumb-inner";

    const crumbTitle = document.createElement("div");
    crumbTitle.className = "scroll-crumb-title";
    const chSpan = document.createElement("span");
    chSpan.className = "scroll-crumb-ch";
    chSpan.textContent = ctx.spyTargets.length > 0 ? ctx.pageLabel + " ·" : ctx.pageLabel;
    const secSpan = document.createElement("span");
    secSpan.textContent = ctx.spyTargets.length > 0 ? ctx.spyTargets[0].label : "";
    crumbTitle.append(chSpan, secSpan);

    const crumbToggle = document.createElement("button");
    crumbToggle.type = "button";
    crumbToggle.className = "scroll-crumb-toggle";
    crumbToggle.setAttribute("aria-expanded", "false");
    crumbToggle.textContent = ctx.headings.length > 0 ? "Sections ▾" : "Jump ▾";

    inner.append(crumbTitle, crumbToggle);

    const crumbMenu = document.createElement("div");
    crumbMenu.className = "scroll-crumb-menu";
    const mList = document.createElement("ul");
    const crumbLinks = [];

    function closeMenu() {
      crumbMenu.classList.remove("is-open");
      crumbToggle.setAttribute("aria-expanded", "false");
    }

    if (ctx.spyTargets.length > 0) {
      for (const t of ctx.spyTargets) {
        const li = document.createElement("li");
        if (t.isSub) li.className = "is-sub";
        const a = document.createElement("a");
        a.href = "#" + t.el.id;
        a.textContent = t.label;
        a.addEventListener("click", () => closeMenu());
        li.append(a);
        mList.append(li);
        crumbLinks.push({ h: t.el, a });
      }
    } else {
      for (const item of railLinks) {
        const li = document.createElement("li");
        const a = item.a.cloneNode(true);
        a.addEventListener("click", () => closeMenu());
        li.append(a);
        mList.append(li);
      }
    }

    const mFoot = document.createElement("div");
    mFoot.className = "scroll-crumb-menu-foot";
    const mArrows = document.createElement("span");
    mArrows.className = "page-rail-arrows";
    mArrows.append(
      makeArrow("prev", ctx.prevHref, ctx.prevTitleText),
      makeArrow("next", ctx.nextHref, ctx.nextTitleText),
    );
    const mTop = document.createElement("a");
    mTop.href = "#";
    mTop.textContent = "↑ Top";
    mTop.addEventListener("click", (e) => {
      e.preventDefault();
      closeMenu();
      window.scrollTo({ top: 0 });
    });
    mFoot.append(mArrows, makeSep(), makeContentsItem(ctx.isContents), makeSep(), mTop);
    crumbMenu.append(mList, mFoot);

    crumb.append(inner, crumbMenu);
    document.body.append(crumb);

    crumbToggle.addEventListener("click", () => {
      const open = crumbMenu.classList.toggle("is-open");
      crumbToggle.setAttribute("aria-expanded", String(open));
    });

    document.addEventListener("click", (e) => {
      if (!crumb.contains(e.target)) closeMenu();
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closeMenu();
    });

    return { crumb, crumbTitle, crumbMenu, crumbToggle, crumbLinks };
  }

  function initScrollSpy(ctx, railRefs, crumbRefs) {
    // Hairline reading progress along the top edge on every scrollable page
    const progressWrap = document.createElement("div");
    progressWrap.className = "read-progress";
    progressWrap.setAttribute("aria-hidden", "true");
    const progressBar = document.createElement("div");
    progressBar.className = "read-progress-bar";
    progressWrap.append(progressBar);
    document.body.append(progressWrap);

    let rafPending = false;
    function updateScroll() {
      rafPending = false;
      const doc = document.documentElement;
      const maxScroll = Math.max(0, doc.scrollHeight - window.innerHeight);
      const y = window.scrollY;
      const ratio = maxScroll > 40 ? Math.min(1, Math.max(0, y / maxScroll)) : 0;

      progressBar.style.transform = `scaleX(${ratio})`;
      progressWrap.classList.toggle("is-visible", maxScroll > 120 && y > 16);

      const { railLinks, staticActiveIdx, railIndicator, railFill, railPct, railTopLink } = railRefs;
      let activeIdx = staticActiveIdx >= 0 ? staticActiveIdx : 0;
      if (ctx.spyTargets.length > 0) {
        const atBottom = maxScroll > 0 && y >= maxScroll - 24;
        if (atBottom) {
          activeIdx = railLinks.length - 1;
        } else {
          const triggerY = 128;
          for (let i = 0; i < railLinks.length; i++) {
            if (railLinks[i].h.getBoundingClientRect().top <= triggerY) {
              activeIdx = i;
            } else {
              break;
            }
          }
        }
      }

      railLinks.forEach((item, i) => {
        item.a.classList.toggle("is-active", i === activeIdx);
        item.a.classList.toggle("is-past", i < activeIdx);
      });

      const activeLink = railLinks[activeIdx]?.a;
      if (railIndicator && activeLink && activeLink.offsetParent) {
        const top = activeLink.offsetTop;
        const height = activeLink.offsetHeight;
        railIndicator.style.transform = `translateY(${top}px)`;
        railIndicator.style.height = `${height}px`;
        if (railFill) railFill.style.height = `${top}px`;
      }

      if (railPct) {
        railPct.textContent = maxScroll > 40 ? Math.round(ratio * 100) + "%" : "";
      }
      if (railTopLink) {
        const showTop = y > 260;
        railTopLink.classList.toggle("is-visible", showTop);
        if (railTopLink.previousElementSibling) {
          railTopLink.previousElementSibling.classList.toggle("is-visible", showTop);
        }
      }

      const { crumb, crumbTitle, crumbMenu, crumbToggle, crumbLinks } = crumbRefs;
      if (crumb) {
        const showCrumb = y > 320;
        crumb.classList.toggle("is-visible", showCrumb);
        if (!showCrumb && crumbMenu) {
          crumbMenu.classList.remove("is-open");
          crumbToggle.setAttribute("aria-expanded", "false");
        }
        if (ctx.spyTargets.length > 0) {
          const secSpan = crumbTitle.lastChild;
          if (secSpan) secSpan.textContent = railLinks[activeIdx].a.textContent;
          crumbLinks.forEach((item, i) => {
            item.a.classList.toggle("is-active", i === activeIdx);
          });
        }
      }
    }

    function scheduleUpdate() {
      if (!rafPending) {
        rafPending = true;
        window.requestAnimationFrame(updateScroll);
      }
    }

    window.addEventListener("scroll", scheduleUpdate, { passive: true });
    window.addEventListener("resize", scheduleUpdate, { passive: true });
    window.addEventListener("hashchange", scheduleUpdate);
    window.addEventListener("load", scheduleUpdate);
    if (document.fonts && document.fonts.ready) {
      document.fonts.ready.then(scheduleUpdate);
    }
    updateScroll();
    window.requestAnimationFrame(() => railRefs.rail.classList.add("is-ready"));
  }

  initKeyboardNav();

  const main = document.querySelector("main");
  if (!main) return;

  const chapterNav = document.querySelector(".chapter-nav");
  const pageStart = document.querySelector(".page-start");
  const tocParts = [...main.querySelectorAll("section.toc-part[id]")];
  const isContents = tocParts.length > 0;
  const scope = pageStart || main;
  const h2s = isContents ? [] : [...scope.querySelectorAll("h2[id]")];
  const headings = isContents ? [] : [...scope.querySelectorAll("h2[id], h3[id]")];
  initCopyButtons(main);
  initSectionAnchors(headings);

  const chapterNumEl = scope.querySelector(".chapter-num");
  const isEpilogue = Boolean(document.getElementById("epilogue"));

  const ctx = {
    isContents,
    isIntro: !isContents && !pageStart,
    isEpilogue,
    h2s,
    headings,
    pageLabel: isContents
      ? "Contents"
      : chapterNumEl
        ? chapterNumEl.textContent.trim()
        : isEpilogue
          ? "Epilogue"
          : "Introduction",
    prevHref: document.querySelector('link[rel="prev"]')?.getAttribute("href") || null,
    nextHref: document.querySelector('link[rel="next"]')?.getAttribute("href") || null,
    prevTitleText: chapterNav?.querySelector(".chapter-nav-prev a")?.textContent?.trim() || "Previous",
    nextTitleText:
      chapterNav?.querySelector(".chapter-nav-next a")?.textContent?.trim() ||
      (isContents ? "Introduction" : "Next"),
    spyTargets: isContents
      ? tocParts.map((el) => ({ el, label: el.dataset.railLabel || el.id, isSub: false }))
      : headings.map((el) => ({
          el,
          label: el.textContent.replace(/^#/, "").trim(),
          isSub: el.tagName === "H3",
        })),
  };

  const railRefs = initOutlineRail(ctx);
  const crumbRefs = initScrollCrumb(ctx, railRefs.railLinks);
  initScrollSpy(ctx, railRefs, crumbRefs);
})();
