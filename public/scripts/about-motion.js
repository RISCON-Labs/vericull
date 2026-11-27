// Adapted from Kokonut UI SmoothTab / Swipe Tabs by @dorianbaffier.
// Copyright (c) 2025 kokonutUI. MIT notice: /licenses/kokonut-ui-MIT.txt
// Source: https://github.com/kokonut-labs/kokonutui/blob/main/components/kokonutui/smooth-tab.tsx
// The indicator geometry, EASE_OUT and clipped-label overlay are adapted here.

(() => {
  "use strict";

  const DURATION = 200;
  const EASE_OUT = [0.23, 1, 0.32, 1];
  const lerp = (a, b, t) => a + (b - a) * t;
  const clamp = (value, min, max) => Math.min(Math.max(value, min), max);

  // SmoothTab's fractional indicator rectangle, adapted to a vertical list.
  function indicatorRect(rects, progress) {
    const last = rects.length - 1;
    if (last < 0) return null;
    const p = clamp(progress, 0, last);
    const index = Math.min(Math.floor(p), Math.max(last - 1, 0));
    const a = rects[index];
    const b = rects[Math.min(index + 1, last)];
    const t = p - index;
    return {
      left: lerp(a.left, b.left, t),
      width: lerp(a.width, b.width, t),
      top: lerp(a.top, b.top, t),
      height: lerp(a.height, b.height, t),
    };
  }

  // Invert the bezier's x coordinate before sampling y: cubic-bezier(.23,1,.32,1).
  function easeOut(time) {
    if (time <= 0 || time >= 1) return clamp(time, 0, 1);
    const sample = (t, a, b) =>
      3 * (1 - t) * (1 - t) * t * a + 3 * (1 - t) * t * t * b + t * t * t;
    let low = 0;
    let high = 1;
    let t = time;
    for (let step = 0; step < 14; step += 1) {
      const x = sample(t, EASE_OUT[0], EASE_OUT[2]);
      if (Math.abs(x - time) < 0.00001) break;
      if (x < time) low = t;
      else high = t;
      t = (low + high) / 2;
    }
    return sample(t, EASE_OUT[1], EASE_OUT[3]);
  }

  function init() {
    const nav = document.querySelector(".about-toc");
    const track = nav && nav.querySelector(".about-toc-track");
    if (!track || nav.dataset.aboutMotionInitialized === "true") return;

    // An unsupported browser keeps the original, fully usable anchor list.
    if (
      typeof window.requestAnimationFrame !== "function" ||
      typeof window.cancelAnimationFrame !== "function" ||
      typeof window.matchMedia !== "function" ||
      typeof window.getComputedStyle !== "function" ||
      !window.CSS ||
      typeof window.CSS.supports !== "function" ||
      !window.CSS.supports("clip-path", "inset(0px 0px 0px 0px round 4px)")
    ) return;

    const links = Array.from(track.querySelectorAll('a[href^="#"]'))
      .filter((link) => link.parentElement === track);
    const sections = links.map((link) =>
      document.getElementById(link.getAttribute("href").slice(1)));
    if (links.length !== 4 || sections.some((section) => !section)) return;
    // Claim initialization before any frame or observer can run.
    nav.dataset.aboutMotionInitialized = "true";

    const media = window.matchMedia("(prefers-reduced-motion: reduce)");
    let reducedMotion = media.matches;
    const overlay = document.createElement("div");
    overlay.className = "about-toc-overlay";
    overlay.setAttribute("aria-hidden", "true");
    // Also safe when the enhancement stylesheet fails to load.
    overlay.hidden = true;
    const labels = links.map((link) => {
      const label = document.createElement("span");
      label.className = "about-toc-label";
      label.textContent = link.textContent;
      overlay.appendChild(label);
      return label;
    });
    track.appendChild(overlay);

    let rects = [];
    let size = { width: 0, height: 0 };
    let sectionTops = [];
    let viewportHeight = 0;
    let maxScrollTop = 0;
    let progress = 0;
    let activeIndex = -1;
    let animation = null;
    let frame = 0;
    let needsMeasure = true;
    let needsScroll = true;
    let snapNext = true;
    let ready = false;

    function stopAnimation() {
      animation = null;
      nav.classList.remove("is-about-moving");
    }

    function paint(value) {
      const rect = indicatorRect(rects, value);
      if (!ready || !rect) return;
      const right = Math.max(0, size.width - rect.left - rect.width);
      const bottom = Math.max(0, size.height - rect.top - rect.height);
      // Background and all light labels share this mask, including mid-slide.
      overlay.style.clipPath = `inset(${rect.top}px ${right}px ${bottom}px ${rect.left}px round 4px)`;
    }

    function measure() {
      const scrollTop = Math.max(0, window.scrollY || window.pageYOffset || 0);
      viewportHeight = window.innerHeight || document.documentElement.clientHeight;
      sectionTops = sections.map((section) =>
        section.getBoundingClientRect().top + scrollTop);
      maxScrollTop = Math.max(0, document.documentElement.scrollHeight - viewportHeight);

      // Keep the overlay hidden if its CSS is unavailable or the list is hidden.
      const hasStyles = window.getComputedStyle(overlay).position === "absolute";
      const box = track.getBoundingClientRect();
      if (!hasStyles || box.width <= 0 || box.height <= 0) {
        ready = false;
        overlay.hidden = true;
        return;
      }
      const ratioX = box.width / (track.offsetWidth || 1);
      const ratioY = box.height / (track.offsetHeight || 1);
      const scaleX = Math.abs(ratioX - 1) < 0.01 ? 1 : ratioX;
      const scaleY = Math.abs(ratioY - 1) < 0.01 ? 1 : ratioY;
      size = { width: box.width / scaleX, height: box.height / scaleY };
      // Subpixel positions retain the source asset's exact label alignment.
      rects = links.map((link) => {
        const rect = link.getBoundingClientRect();
        return {
          left: (rect.left - box.left) / scaleX,
          width: rect.width / scaleX,
          top: (rect.top - box.top) / scaleY,
          height: rect.height / scaleY,
        };
      });
      // All geometry reads precede writes; scrolling never repeats these reads.
      labels.forEach((label, index) => {
        const rect = rects[index];
        label.style.left = `${rect.left}px`;
        label.style.top = `${rect.top}px`;
        label.style.width = `${rect.width}px`;
        label.style.height = `${rect.height}px`;
      });
      ready = true;
    }

    function currentSection() {
      const scrollTop = Math.max(0, window.scrollY || window.pageYOffset || 0);
      // A heading crossing the top reading line becomes current. At the page
      // end, the final short section can be current without reaching that line.
      if (maxScrollTop > 0 && scrollTop >= maxScrollTop - 2) return links.length - 1;
      const readingLine = scrollTop + Math.min(120, Math.max(24, viewportHeight * 0.18));
      let index = 0;
      for (let next = 1; next < sectionTops.length; next += 1) {
        if (sectionTops[next] > readingLine) break;
        index = next;
      }
      return index;
    }

    function animationValue(now) {
      const time = clamp((now - animation.start) / DURATION, 0, 1);
      return lerp(animation.from, animation.to, easeOut(time));
    }

    function settle(index, instant, now) {
      if (animation) progress = animationValue(now);
      stopAnimation();
      if (instant || reducedMotion || !ready || Math.abs(progress - index) < 0.0001) {
        progress = index;
        paint(progress);
        return;
      }
      animation = { from: progress, to: index, start: now };
      nav.classList.add("is-about-moving");
    }

    function update(now) {
      frame = 0;
      if (!track.isConnected || document.hidden) return;
      const instant = snapNext || needsMeasure || activeIndex < 0;
      snapNext = false;
      if (needsMeasure) {
        needsMeasure = false;
        measure();
      }
      if (needsScroll) {
        needsScroll = false;
        const next = currentSection();
        if (next !== activeIndex) {
          links.forEach((link, index) => {
            if (index === next) link.setAttribute("aria-current", "location");
            else link.removeAttribute("aria-current");
          });
          activeIndex = next;
          settle(next, instant, now);
        } else if (instant) {
          settle(next, true, now);
        }
      }
      if (animation) {
        progress = animationValue(now);
        paint(progress);
        if (now - animation.start >= DURATION) stopAnimation();
      }
      if (ready) {
        nav.classList.add("has-about-motion");
        overlay.hidden = false;
      }
      // No timer or animation frame remains queued once the 200ms move ends.
      if (animation) frame = window.requestAnimationFrame(update);
    }

    function schedule(measureAgain = false, instant = false) {
      needsMeasure = needsMeasure || measureAgain;
      needsScroll = true;
      snapNext = snapNext || instant;
      if (!frame && !document.hidden && track.isConnected) {
        frame = window.requestAnimationFrame(update);
      }
    }

    function syncMotionPreference() {
      reducedMotion = media.matches;
      stopAnimation();
      schedule(false, true);
    }

    // No click or keyboard interception: native anchors, history and focus stay native.
    window.addEventListener("scroll", () => schedule(), { passive: true });
    window.addEventListener("hashchange", () => schedule(true));
    window.addEventListener("resize", () => schedule(true, true), { passive: true });
    window.addEventListener("load", () => schedule(true, true), { once: true });
    window.addEventListener("pageshow", () => schedule(true, true));
    window.addEventListener("pagehide", () => {
      if (frame) window.cancelAnimationFrame(frame);
      frame = 0;
      stopAnimation();
    });
    document.addEventListener("visibilitychange", () => {
      if (document.hidden) {
        if (frame) window.cancelAnimationFrame(frame);
        frame = 0;
        stopAnimation();
      } else schedule(true, true);
    });
    if (typeof media.addEventListener === "function") {
      media.addEventListener("change", syncMotionPreference);
    } else if (typeof media.addListener === "function") {
      media.addListener(syncMotionPreference);
    }
    if (typeof window.ResizeObserver === "function") {
      const observer = new window.ResizeObserver(() => schedule(true, true));
      observer.observe(track);
      const main = sections[0].parentElement;
      if (main) observer.observe(main);
      sections.forEach((section) => observer.observe(section));
    }
    if (document.fonts && document.fonts.ready) {
      document.fonts.ready.then(() => schedule(true, true)).catch(() => undefined);
    }
    schedule(true, true);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init, { once: true });
  } else init();
})();
