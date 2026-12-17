"use strict";

/* Inline SVG icons: one style, 1.5px stroke, 24x24 viewBox, built with DOM APIs (no innerHTML). */
(function () {
  const NS = "http://www.w3.org/2000/svg";

  const ICONS = {
    "check-square": [
      ["rect", { x: 3, y: 3, width: 18, height: 18, rx: 4 }],
      ["path", { d: "M7.5 12.2l3 3 6-6.4" }],
    ],
    "chevron-down": [["path", { d: "M6 9l6 6 6-6" }]],
    "chevron-up": [["path", { d: "M6 15l6-6 6 6" }]],
    "chevron-right": [["path", { d: "M9 6l6 6-6 6" }]],
    clock: [
      ["circle", { cx: 12, cy: 12, r: 9 }],
      ["path", { d: "M12 7v5l3.5 2" }],
    ],
    stack: [
      ["path", { d: "M12 3l9 5-9 5-9-5 9-5z" }],
      ["path", { d: "M3 12l9 5 9-5" }],
      ["path", { d: "M3 16l9 5 9-5" }],
    ],
    coin: [
      ["circle", { cx: 12, cy: 12, r: 9 }],
      ["path", { d: "M12 6.5v11" }],
      ["path", { d: "M14.6 9.1c-.6-.7-1.5-1.1-2.6-1.1-1.6 0-2.8.8-2.8 1.9 0 2.5 5.6 1.2 5.6 3.7 0 1.1-1.2 1.9-2.8 1.9-1.1 0-2-.4-2.6-1.1" }],
    ],
    play: [["path", { d: "M8 5.5v13l11-6.5-11-6.5z" }]],
    shield: [
      ["path", { d: "M12 3l7 3v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6l7-3z" }],
    ],
    person: [
      ["circle", { cx: 12, cy: 8, r: 3.5 }],
      ["path", { d: "M5 20c.8-3.4 3.5-5.5 7-5.5s6.2 2.1 7 5.5" }],
    ],
    "lock-open": [
      ["rect", { x: 5, y: 11, width: 14, height: 9, rx: 2 }],
      ["path", { d: "M8 11V8a4 4 0 0 1 7.7-1.5" }],
    ],
    key: [
      ["circle", { cx: 8, cy: 15, r: 3.5 }],
      ["path", { d: "M10.5 12.5L20 3" }],
      ["path", { d: "M16 7l3 3" }],
      ["path", { d: "M13.5 9.5l2 2" }],
    ],
    help: [
      ["circle", { cx: 12, cy: 12, r: 9 }],
      ["path", { d: "M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .9-1 1.7" }],
      ["circle", { cx: 12, cy: 17, r: 0.8, fill: "currentColor", stroke: "none" }],
    ],
    folder: [
      ["path", { d: "M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z" }],
    ],
    mail: [
      ["rect", { x: 3, y: 5, width: 18, height: 14, rx: 2 }],
      ["path", { d: "M3.5 6.5l8.5 6.5 8.5-6.5" }],
    ],
    doc: [
      ["path", { d: "M7 3h7l4 4v13a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1z" }],
      ["path", { d: "M14 3v4h4" }],
      ["path", { d: "M9 12h6" }],
      ["path", { d: "M9 16h6" }],
    ],
    chat: [
      ["path", { d: "M4 6a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H9l-5 4V6z" }],
    ],
    quote: [
      ["path", { d: "M9.5 7H6a2 2 0 0 0-2 2v3h4.5v5H5" }],
      ["path", { d: "M19.5 7H16a2 2 0 0 0-2 2v3h4.5v5H15" }],
    ],
    "quote-mark": [
      ["path", {
        d: "M10.6 6.8C7 7.6 4.5 10.3 4.5 13.6c0 2.3 1.6 3.9 3.7 3.9 1.8 0 3.1-1.3 3.1-3 0-1.6-1.2-2.8-2.8-2.8-.2 0-.5 0-.7.1.4-1.5 1.7-2.7 3.4-3.3l-.6-1.7z",
        fill: "currentColor",
        stroke: "none",
      }],
      ["path", {
        d: "M10.6 6.8C7 7.6 4.5 10.3 4.5 13.6c0 2.3 1.6 3.9 3.7 3.9 1.8 0 3.1-1.3 3.1-3 0-1.6-1.2-2.8-2.8-2.8-.2 0-.5 0-.7.1.4-1.5 1.7-2.7 3.4-3.3l-.6-1.7z",
        fill: "currentColor",
        stroke: "none",
        transform: "translate(8.4 0)",
      }],
    ],
    book: [
      ["path", { d: "M4 19V5a2 2 0 0 1 2-2h13v14H6a2 2 0 0 0-2 2z" }],
      ["path", { d: "M4 19a2 2 0 0 0 2 2h13" }],
    ],
    external: [
      ["path", { d: "M14 4h6v6" }],
      ["path", { d: "M20 4l-9 9" }],
      ["path", { d: "M18 13v5a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h5" }],
    ],
    check: [["path", { d: "M5 12.5l4.5 4.5L19 7.5" }]],
    "check-circle": [
      ["circle", { cx: 12, cy: 12, r: 9 }],
      ["path", { d: "M8 12.5l2.8 2.8L16 9.5" }],
    ],
    lock: [
      ["rect", { x: 5, y: 11, width: 14, height: 9, rx: 2 }],
      ["path", { d: "M8 11V8a4 4 0 0 1 8 0v3" }],
    ],
    pulse: [["path", { d: "M3 12h4l2.5-6 4 12 2.5-6h5" }]],
    "arrow-right": [
      ["path", { d: "M4 12h15" }],
      ["path", { d: "M13 6l6 6-6 6" }],
    ],
    "arrow-up": [
      ["path", { d: "M12 19V5" }],
      ["path", { d: "M6 11l6-6 6 6" }],
    ],
    "arrow-down": [
      ["path", { d: "M12 5v14" }],
      ["path", { d: "M6 13l6 6 6-6" }],
    ],
    x: [
      ["path", { d: "M6 6l12 12" }],
      ["path", { d: "M18 6L6 18" }],
    ],
    search: [
      ["circle", { cx: 11, cy: 11, r: 6.5 }],
      ["path", { d: "M16 16l4.5 4.5" }],
    ],
    filter: [
      ["path", { d: "M4 6h16" }],
      ["path", { d: "M7 12h10" }],
      ["path", { d: "M10 18h4" }],
    ],
    copy: [
      ["rect", { x: 8, y: 8, width: 12, height: 12, rx: 2 }],
      ["path", { d: "M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2" }],
    ],
    alert: [
      ["path", { d: "M12 4l9 15.5H3L12 4z" }],
      ["path", { d: "M12 10v4" }],
      ["circle", { cx: 12, cy: 16.8, r: 0.8, fill: "currentColor", stroke: "none" }],
    ],
    cloud: [
      ["path", { d: "M7 18h10a4 4 0 0 0 .7-7.94A6 6 0 0 0 6 10.5 3.75 3.75 0 0 0 7 18z" }],
    ],
    dots: [
      ["circle", { cx: 6, cy: 12, r: 1.4, fill: "currentColor", stroke: "none" }],
      ["circle", { cx: 12, cy: 12, r: 1.4, fill: "currentColor", stroke: "none" }],
      ["circle", { cx: 18, cy: 12, r: 1.4, fill: "currentColor", stroke: "none" }],
    ],
  };

  function icon(name, size) {
    const svg = document.createElementNS(NS, "svg");
    const px = size || 18;
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("width", String(px));
    svg.setAttribute("height", String(px));
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.5");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("class", "icon");
    const defs = ICONS[name] || ICONS.help;
    for (const def of defs) {
      const el = document.createElementNS(NS, def[0]);
      const attrs = def[1] || {};
      for (const key of Object.keys(attrs)) el.setAttribute(key, String(attrs[key]));
      svg.appendChild(el);
    }
    return svg;
  }

  function initIcons(root) {
    const scope = root || document;
    const nodes = scope.querySelectorAll("[data-icon]");
    for (const node of nodes) {
      const name = node.getAttribute("data-icon");
      const size = parseInt(node.getAttribute("data-size") || "18", 10);
      node.replaceChildren(icon(name, size));
      node.removeAttribute("data-icon");
    }
  }

  window.Icons = { icon: icon, initIcons: initIcons, has: function (n) { return !!ICONS[n]; } };
})();
