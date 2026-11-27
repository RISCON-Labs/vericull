// SPDX-License-Identifier: MIT OR Apache-2.0

export async function readBoundedBytes(request, limit) {
  const declaredLength = Number(request.headers.get("content-length"));
  if (Number.isFinite(declaredLength) && declaredLength > limit) return { status: 413 };
  if (!request.body || typeof request.body.getReader !== "function") return { status: 400 };

  const reader = request.body.getReader();
  const chunks = [];
  let length = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
      length += bytes.byteLength;
      if (length > limit) {
        await reader.cancel().catch(() => {});
        return { status: 413 };
      }
      chunks.push(bytes);
    }
  } catch {
    return { status: 400 };
  } finally {
    reader.releaseLock();
  }

  const bytes = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { bytes };
}
