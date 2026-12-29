// Invite links (`peerdesk://<ID>`) and their QR code. Opening one only
// asks whether to connect (src-tauri/src/invite.rs); the other side is asked as
// always.

import qrcode from "qrcode-generator";

export const inviteLink = (id: string) => `peerdesk://${id}`;

/** The ID in a pasted invite link; anything else comes back as it is. */
export function idFrom(text: string) {
  const link = /^peerdesk:\/*([0-9a-f]{64})\/*$/i.exec(text.trim());
  return link ? link[1].toLowerCase() : text.trim();
}

/** `text` as a QR code, dark squares only: the box around it is white. */
export function qrSvg(text: string) {
  const qr = qrcode(0, "M");
  qr.addData(text);
  qr.make();
  const n = qr.getModuleCount();
  let path = "";
  for (let y = 0; y < n; y++) {
    for (let x = 0; x < n; x++) if (qr.isDark(y, x)) path += `M${x} ${y}h1v1h-1z`;
  }
  return `<svg viewBox="0 0 ${n} ${n}" shape-rendering="crispEdges"><path fill="#000" d="${path}"/></svg>`;
}
