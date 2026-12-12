const paths = {
  mail: "M3 5h18v14H3z M3 6l9 7 9-7",
  inbox: "M3 13l4-9h10l4 9v7H3z M3 13h5l2 3h4l2-3h5",
  star: "M12 2l3.1 6.4 7 1-5.1 5 1.2 7-6.2-3.3-6.2 3.3 1.2-7-5.1-5 7-1z",
  trash: "M3 6h18 M9 6V3h6v3 M6 6l1 15h10l1-15 M10 10v7m4-7v7",
  stack: "M2 7l10-5 10 5-10 5z M2 12l10 5 10-5 M2 17l10 5 10-5",
  lock: "M5 10h14v11H5z M8 10V7a4 4 0 0 1 8 0v3 M12 14v3",
  key: "M14 13a6 6 0 1 0-3-3L3 18v4h5v-3h3v-3z M17 7h.1",
  search: "M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0 M15 15l6 6",
  download: "M12 3v12 M7 10l5 5 5-5 M4 15v5h16v-5",
  shield: "M12 2l8 3v6q0 7-8 11-8-4-8-11V5z M8 11l3 3 5-5",
  left: "M20 12H4 M11 5l-7 7 7 7",
  close: "M6 6l12 12M6 18L18 6",
  refresh: "M20 10a8 8 0 1 0-2 8 M20 4v6h-6",
  sort: "M4 5h10M4 11h7M4 17h4M18 5v15m-4-4 4 4 4-4",
  settings: "M3 6h5m4 0h9M3 18h10m4 0h4M8 3h4v6H8zM13 15h4v6h-4z",
  code: "M7 6l-6 6 6 6M17 6l6 6-6 6M14 4l-4 16",
  restore: "M4 4v6h6 M4 10a8 8 0 1 1 1 7",
  clip: "M8 13l7-7a3 3 0 0 1 4 4L9 20a5 5 0 0 1-7-7L13 2 M6 15l10-10",
};
export function icon(name) {
  const ns = "http://www.w3.org/2000/svg",
    svg = document.createElementNS(ns, "svg"),
    p = document.createElementNS(ns, "path");
  for (const [k, v] of Object.entries({
    viewBox: "0 0 24 24",
    stroke: "currentColor",
    fill: "none",
    "stroke-width": 1.7,
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
    "aria-hidden": true,
  }))
    svg.setAttribute(k, v);
  p.setAttribute("d", paths[name]);
  svg.append(p);
  return svg;
}
for (const node of document.querySelectorAll("[data-icon]"))
  node.prepend(icon(node.dataset.icon));
