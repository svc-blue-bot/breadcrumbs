// Draws an OpenSSH-style randomart fingerprint (the "drunken bishop" walk) of a block of text.
// The picture is the SHA-256 of the text, so if the text changes, the picture changes.
(function () {
  "use strict";
  var W = 17, H = 9, CHARS = " .o+=*BOX@%&#/^SE";

  function walk(bytes) {
    var field = [], x = 8, y = 4, i, b, s;
    for (i = 0; i < W * H; i++) field.push(0);
    for (i = 0; i < bytes.length; i++) {
      b = bytes[i];
      for (s = 0; s < 4; s++) {
        x += (b & 1) ? 1 : -1;
        y += (b & 2) ? 1 : -1;
        x = Math.max(0, Math.min(W - 1, x));
        y = Math.max(0, Math.min(H - 1, y));
        if (field[y * W + x] < CHARS.length - 3) field[y * W + x]++;
        b >>= 2;
      }
    }
    field[4 * W + 8] = CHARS.length - 2; // S
    field[y * W + x] = CHARS.length - 1; // E
    return field;
  }

  function frame(label, text) {
    label = "[" + label + "]";
    var left = Math.floor((W - label.length) / 2);
    return "+" + "-".repeat(Math.max(0, left)) + label + "-".repeat(Math.max(0, W - left - label.length)) + "+";
  }

  function draw(field, label) {
    var rows = [frame(label.slice(0, W - 2))], y, x, line;
    for (y = 0; y < H; y++) {
      line = "|";
      for (x = 0; x < W; x++) line += CHARS.charAt(field[y * W + x]);
      rows.push(line + "|");
    }
    rows.push(frame("SHA256"));
    return rows.join("\n");
  }

  function b64(bytes) {
    var s = "";
    bytes.forEach(function (c) { s += String.fromCharCode(c); });
    return btoa(s).replace(/=+$/, "");
  }

  if (!window.crypto || !crypto.subtle || !window.TextEncoder) return;
  document.querySelectorAll("pre.randomart").forEach(function (pre) {
    var src = document.getElementById(pre.getAttribute("data-src"));
    if (!src) return;
    var text = src.textContent.replace(/\s+/g, " ").trim();
    crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)).then(function (buf) {
      var bytes = new Uint8Array(buf);
      pre.textContent = draw(walk(bytes), pre.getAttribute("data-label") || "post");
      var cap = pre.parentNode.querySelector(".sha");
      if (cap) cap.textContent = "SHA256:" + b64(bytes);
    });
  });
})();
