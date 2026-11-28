// 应用图标解码、Apple CgBI PNG 反混淆与自定义图标生成：
// - 支持将 Xcode 编译产物中的 Apple 私有 `CgBI` PNG（裸 deflate + BGRA 预乘 Alpha）还原为标准 RGBA PNG
// - 支持纯 TypeScript 标准 PNG 解码、居中正方形裁剪、双线性缩放、白底去透明合成（防止透明区域在 iOS 桌面变黑）
// - 在 Scripting 环境自动调用原生 `UIImage` 先将 JPEG / HEIC / WebP 照片转成 PNG 字节，再生成 120/180/152/167 四档图标

import { concat, utf8 } from "../core/bytes";
import { crc32, deflateRaw, inflateRaw, inflateZlib } from "./crypto_pure";

declare const UIImage:
  | {
      fromData(data: unknown): { width: number; height: number } | null;
      fromFile(path: string): { width: number; height: number } | null;
    }
  | undefined;

declare const Data:
  | {
      fromUint8Array(bytes: Uint8Array): unknown;
      fromPNG(image: unknown): { toUint8Array(): Uint8Array | null } | null;
    }
  | undefined;

export const CUSTOM_ICON_SPECS: ReadonlyArray<[string, number]> = [
  ["LocalStoreIcon60x60@2x.png", 120],
  ["LocalStoreIcon60x60@3x.png", 180],
  ["LocalStoreIcon76x76@2x~ipad.png", 152],
  ["LocalStoreIcon83.5x83.5@2x~ipad.png", 167],
];

const PNG_SIG = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

export interface RgbaBitmap {
  width: number;
  height: number;
  rgba: Uint8Array; // length = width * height * 4
}

function readU32BE(b: Uint8Array, o: number): number {
  return new DataView(b.buffer, b.byteOffset, b.byteLength).getUint32(o, false);
}

function writeU32BE(v: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, v >>> 0, false);
  return b;
}

export function isPngBytes(b: Uint8Array): boolean {
  if (b.length < 8) return false;
  for (let i = 0; i < 8; i++) {
    if (b[i] !== PNG_SIG[i]) return false;
  }
  return true;
}

export function isCgbiCrushedPng(b: Uint8Array): boolean {
  return (
    b.length > 16 &&
    isPngBytes(b) &&
    b[12] === 0x43 &&
    b[13] === 0x67 &&
    b[14] === 0x42 &&
    b[15] === 0x49
  );
}

function unfilterPngScanlines(
  filtered: Uint8Array,
  width: number,
  height: number,
  bpp: number
): Uint8Array {
  const stride = width * bpp;
  if (filtered.length < (stride + 1) * height) {
    throw new Error("PNG scanline buffer truncated");
  }
  const pixels = new Uint8Array(stride * height);
  for (let y = 0; y < height; y++) {
    const lineOff = y * (stride + 1);
    const filterType = filtered[lineOff];
    const rowOff = y * stride;
    const upOff = (y - 1) * stride;

    for (let x = 0; x < stride; x++) {
      const a = x >= bpp ? pixels[rowOff + x - bpp] : 0;
      const b = y > 0 ? pixels[upOff + x] : 0;
      const c = y > 0 && x >= bpp ? pixels[upOff + x - bpp] : 0;
      let pred = 0;
      switch (filterType) {
        case 0:
          pred = 0;
          break;
        case 1:
          pred = a;
          break;
        case 2:
          pred = b;
          break;
        case 3:
          pred = (a + b) >>> 1;
          break;
        case 4: {
          const p = a + b - c;
          const pa = Math.abs(p - a);
          const pb = Math.abs(p - b);
          const pc = Math.abs(p - c);
          pred = pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
          break;
        }
        default:
          throw new Error(`Unsupported PNG filter: ${filterType}`);
      }
      pixels[rowOff + x] = (filtered[lineOff + 1 + x] + pred) & 0xff;
    }
  }
  return pixels;
}

/** 解码标准 8-bit PNG 或 Apple CgBI 混淆 PNG 为直通 RGBA 位图。 */
export function decodePngToRgba(png: Uint8Array): RgbaBitmap {
  if (!isPngBytes(png)) {
    throw new Error("不是有效的 PNG 图像");
  }
  const crushed = isCgbiCrushedPng(png);
  let at = 8;
  let width = 0;
  let height = 0;
  let bitDepth = 0;
  let colorType = 0;
  let interlace = 0;
  let palette: Uint8Array | null = null;
  let trns: Uint8Array | null = null;
  const idats: Uint8Array[] = [];

  while (at + 8 <= png.length) {
    const len = readU32BE(png, at);
    if (at + 12 + len > png.length) break;
    const type = String.fromCharCode(png[at + 4], png[at + 5], png[at + 6], png[at + 7]);
    const body = png.subarray(at + 8, at + 8 + len);
    if (type === "IHDR" && len === 13) {
      width = readU32BE(body, 0);
      height = readU32BE(body, 4);
      bitDepth = body[8];
      colorType = body[9];
      interlace = body[12];
    } else if (type === "PLTE") {
      palette = body;
    } else if (type === "tRNS") {
      trns = body;
    } else if (type === "IDAT") {
      idats.push(body);
    } else if (type === "IEND") {
      break;
    }
    at += 12 + len;
  }

  if (width <= 0 || height <= 0 || width > 4096 || height > 4096) {
    throw new Error(`不支持的 PNG 尺寸: ${width}x${height}`);
  }
  if (bitDepth !== 8 || interlace !== 0) {
    throw new Error("仅支持 8-bit 非隔行扫描 PNG");
  }

  let channels = 0;
  if (colorType === 6) channels = 4;
  else if (colorType === 2) channels = 3;
  else if (colorType === 3) channels = 1;
  else if (colorType === 4) channels = 2;
  else if (colorType === 0) channels = 1;
  else throw new Error(`不支持的 PNG 色彩模式: ${colorType}`);

  const compressed = concat(...idats);
  const filtered = crushed ? inflateRaw(compressed) : inflateZlib(compressed);
  const rawPixels = unfilterPngScanlines(filtered, width, height, channels);

  const rgba = new Uint8Array(width * height * 4);
  const count = width * height;

  if (crushed) {
    // Apple CgBI: BGRA 预乘 Alpha -> 直通 RGBA
    for (let i = 0; i < count; i++) {
      const s = i * channels;
      const d = i * 4;
      const b = rawPixels[s];
      const g = rawPixels[s + 1];
      const r = rawPixels[s + 2];
      const a = channels === 4 ? rawPixels[s + 3] : 255;
      if (a === 0) {
        rgba[d] = 0;
        rgba[d + 1] = 0;
        rgba[d + 2] = 0;
        rgba[d + 3] = 0;
      } else {
        rgba[d] = Math.min(255, Math.floor((r * 255 + (a >> 1)) / a));
        rgba[d + 1] = Math.min(255, Math.floor((g * 255 + (a >> 1)) / a));
        rgba[d + 2] = Math.min(255, Math.floor((b * 255 + (a >> 1)) / a));
        rgba[d + 3] = a;
      }
    }
  } else if (colorType === 6) {
    rgba.set(rawPixels);
  } else if (colorType === 2) {
    for (let i = 0; i < count; i++) {
      rgba[i * 4] = rawPixels[i * 3];
      rgba[i * 4 + 1] = rawPixels[i * 3 + 1];
      rgba[i * 4 + 2] = rawPixels[i * 3 + 2];
      rgba[i * 4 + 3] = 255;
    }
  } else if (colorType === 3 && palette) {
    for (let i = 0; i < count; i++) {
      const idx = rawPixels[i];
      rgba[i * 4] = palette[idx * 3] ?? 0;
      rgba[i * 4 + 1] = palette[idx * 3 + 1] ?? 0;
      rgba[i * 4 + 2] = palette[idx * 3 + 2] ?? 0;
      rgba[i * 4 + 3] = trns && idx < trns.length ? trns[idx] : 255;
    }
  } else if (colorType === 4) {
    for (let i = 0; i < count; i++) {
      const v = rawPixels[i * 2];
      rgba[i * 4] = v;
      rgba[i * 4 + 1] = v;
      rgba[i * 4 + 2] = v;
      rgba[i * 4 + 3] = rawPixels[i * 2 + 1];
    }
  } else {
    for (let i = 0; i < count; i++) {
      const v = rawPixels[i];
      rgba[i * 4] = v;
      rgba[i * 4 + 1] = v;
      rgba[i * 4 + 2] = v;
      rgba[i * 4 + 3] = 255;
    }
  }

  return { width, height, rgba };
}

function makeZlibStream(raw: Uint8Array): Uint8Array {
  const deflated = deflateRaw(raw, 6);
  // 计算 Adler-32
  let s1 = 1;
  let s2 = 0;
  for (let i = 0; i < raw.length; i++) {
    s1 = (s1 + raw[i]) % 65521;
    s2 = (s2 + s1) % 65521;
  }
  const adler = ((s2 << 16) | s1) >>> 0;
  return concat(new Uint8Array([0x78, 0x9c]), deflated, writeU32BE(adler));
}

function pngChunk(typeAscii: string, body: Uint8Array): Uint8Array {
  const typeBytes = utf8(typeAscii);
  const crc = crc32(concat(typeBytes, body));
  return concat(writeU32BE(body.length), typeBytes, body, writeU32BE(crc));
}

/** 编码不带透明通道的 24-bit RGB PNG（iOS 主屏幕图标规范，防止透明像素变黑）或 32-bit RGBA PNG。 */
export function encodePng(bitmap: RgbaBitmap, keepAlpha = false): Uint8Array {
  const { width, height, rgba } = bitmap;
  const channels = keepAlpha ? 4 : 3;
  const stride = width * channels;
  const scanlines = new Uint8Array((stride + 1) * height);

  for (let y = 0; y < height; y++) {
    const rowOff = y * (stride + 1);
    scanlines[rowOff] = 0; // filter = None
    for (let x = 0; x < width; x++) {
      const s = (y * width + x) * 4;
      const d = rowOff + 1 + x * channels;
      const a = rgba[s + 3];
      if (keepAlpha) {
        scanlines[d] = rgba[s];
        scanlines[d + 1] = rgba[s + 1];
        scanlines[d + 2] = rgba[s + 2];
        scanlines[d + 3] = a;
      } else {
        // 白底合成: out = src * alpha + 255 * (1 - alpha)
        scanlines[d] = Math.floor((rgba[s] * a + 255 * (255 - a) + 127) / 255);
        scanlines[d + 1] = Math.floor((rgba[s + 1] * a + 255 * (255 - a) + 127) / 255);
        scanlines[d + 2] = Math.floor((rgba[s + 2] * a + 255 * (255 - a) + 127) / 255);
      }
    }
  }

  const ihdr = new Uint8Array(13);
  const dv = new DataView(ihdr.buffer);
  dv.setUint32(0, width, false);
  dv.setUint32(4, height, false);
  ihdr[8] = 8; // bit depth
  ihdr[9] = keepAlpha ? 6 : 2; // RGBA or RGB
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  return concat(
    PNG_SIG,
    pngChunk("IHDR", ihdr),
    pngChunk("IDAT", makeZlibStream(scanlines)),
    pngChunk("IEND", new Uint8Array(0))
  );
}

/** 将 Apple CgBI PNG 转为普通浏览器/Image 组件可读的标准 PNG。 */
export function uncrushCgbiPng(input: Uint8Array): Uint8Array {
  if (!isCgbiCrushedPng(input)) return input;
  return encodePng(decodePngToRgba(input), true);
}

/** 居中裁剪为正方形并双线性缩放到 `targetPx x targetPx`。 */
export function cropAndResizeSquare(src: RgbaBitmap, targetPx: number): RgbaBitmap {
  const side = Math.min(src.width, src.height);
  const x0 = Math.floor((src.width - side) / 2);
  const y0 = Math.floor((src.height - side) / 2);
  const out = new Uint8Array(targetPx * targetPx * 4);

  for (let dy = 0; dy < targetPx; dy++) {
    const sy = y0 + ((dy + 0.5) * side) / targetPx - 0.5;
    const sy0 = Math.max(y0, Math.min(y0 + side - 1, Math.floor(sy)));
    const sy1 = Math.max(y0, Math.min(y0 + side - 1, sy0 + 1));
    const wy = Math.max(0, Math.min(1, sy - sy0));

    for (let dx = 0; dx < targetPx; dx++) {
      const sx = x0 + ((dx + 0.5) * side) / targetPx - 0.5;
      const sx0 = Math.max(x0, Math.min(x0 + side - 1, Math.floor(sx)));
      const sx1 = Math.max(x0, Math.min(x0 + side - 1, sx0 + 1));
      const wx = Math.max(0, Math.min(1, sx - sx0));

      const p00 = (sy0 * src.width + sx0) * 4;
      const p10 = (sy0 * src.width + sx1) * 4;
      const p01 = (sy1 * src.width + sx0) * 4;
      const p11 = (sy1 * src.width + sx1) * 4;
      const dst = (dy * targetPx + dx) * 4;

      for (let c = 0; c < 4; c++) {
        const top = src.rgba[p00 + c] * (1 - wx) + src.rgba[p10 + c] * wx;
        const bot = src.rgba[p01 + c] * (1 - wx) + src.rgba[p11 + c] * wx;
        out[dst + c] = Math.round(top * (1 - wy) + bot * wy);
      }
    }
  }
  return { width: targetPx, height: targetPx, rgba: out };
}

/**
 * 将任意用户选择的图像字节（PNG / CgBI PNG，或在 Scripting 环境下经原生 UIImage 解码的 JPEG / HEIC）
 * 转换为标准 RGBA 位图。
 */
export function decodeAnyImageToRgba(imageBytes: Uint8Array): RgbaBitmap {
  if (isPngBytes(imageBytes)) {
    return decodePngToRgba(imageBytes);
  }
  if (
    typeof UIImage !== "undefined" &&
    UIImage !== null &&
    typeof Data !== "undefined" &&
    Data !== null
  ) {
    const rawData = Data.fromUint8Array(imageBytes);
    const uiImg = rawData ? UIImage.fromData(rawData) : null;
    const pngBytes = uiImg ? Data.fromPNG(uiImg)?.toUint8Array() : null;
    if (pngBytes) {
      return decodePngToRgba(pngBytes);
    }
  }
  throw new Error("无法读取该图片，请选择 PNG 或 JPEG 格式的图标图像。");
}

/** 生成替换主应用图标所需的 4 张不透明正方形 PNG 文件（120/180/152/167 px）。 */
export function buildCustomIconFiles(imageBytes: Uint8Array): Array<[string, Uint8Array]> {
  const src = decodeAnyImageToRgba(imageBytes);
  return CUSTOM_ICON_SPECS.map(([fileName, px]) => {
    const resized = cropAndResizeSquare(src, px);
    return [fileName, encodePng(resized, false)];
  });
}
