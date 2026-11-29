/*
 * Mirage landing motion — entrance and scroll reveals, GSAP-driven.
 * GSAP is vendored (assets/js/vendor/gsap.min.js, the unmodified npm
 * gsap@3.13.0 dist); the site never loads from a CDN.
 *
 * Discipline:
 *  - Content is fully visible without this script: initial states are
 *    set by JS only after GSAP is confirmed on the page, so no-JS
 *    visitors and any script failure render the complete page.
 *  - prefers-reduced-motion: nothing moves, nothing is hidden.
 *  - The IntersectionObserver (not ScrollTrigger) drives the reveals,
 *    keeping the vendored footprint to a single file.
 */
(function () {
  "use strict";
  var reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (reduced || typeof window.gsap === "undefined") return;

  var g = window.gsap;
  var EASE = "power2.out";

  // Hero entrance: eyebrow, title, lede, actions, meta — staggered a
  // little, fast, out of the way.
  var hero = document.querySelector(".hero-inner");
  if (hero && hero.children.length) {
    var items = hero.children;
    g.set(items, { opacity: 0, y: 18 });
    var tl = g.timeline({ defaults: { duration: 0.55, ease: EASE } });
    for (var i = 0; i < items.length; i++) {
      tl.to(items[i], { opacity: 1, y: 0 }, 0.08 + i * 0.09);
    }
  }

  // Scroll reveals: each section's children rise in as the section
  // enters the viewport; revealed once, then unobserved. If the
  // observer cannot be constructed, nothing is hidden — the page just
  // renders complete and still.
  try {
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) {
        if (!en.isIntersecting) return;
        io.unobserve(en.target);
        g.to(en.target, { opacity: 1, y: 0, duration: 0.55, ease: EASE });
      });
    }, { threshold: 0.15 });
    var targets = document.querySelectorAll(".section-inner > *");
    Array.prototype.forEach.call(targets, function (el) {
      g.set(el, { opacity: 0, y: 14 });
      io.observe(el);
    });
    // Safety net: if anything is still unrevealed when the tab is
    // hidden (observer edge cases), show the page whole.
    document.addEventListener("visibilitychange", function () {
      if (document.hidden) {
        g.set(".hero-inner > *, .section-inner > *", { clearProps: "opacity,transform" });
      }
    });
  } catch (e) { /* no observer: the page renders complete and still */ }
})();
