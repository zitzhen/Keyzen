// @license AGPL-3.0-only
// Regenerate the site's brand assets from the source artwork.
//
// The artwork is not maintained here; it lives in its own repository so the
// PSDs do not have to be cloned by everyone who only wants to build the site:
//
//   git clone --depth 1 https://github.com/zitzhen/keyzen-icon .icon-src
//   node scripts/make-site-icons.mjs .icon-src
//
// Output is committed under src/site/public, because the build must not depend
// on a network fetch or on sharp being installed. Run this only when the
// artwork changes, then commit the result.
//
// Two constraints shape what comes out:
//
//   1. The lockup is drawn as white light on black. On the light theme a white
//      logo is invisible, so it is emitted twice -- an ink version for light
//      backgrounds and the original for dark ones -- and the page picks one
//      with <picture>. Keying the black background to alpha has to happen
//      before that, and it has to be additive (alpha = max(r,g,b)) rather than
//      luminance, or the orange nodes come out yellow and half-transparent.
//   2. The tab icon has the same problem in a smaller place, and transparency
//      alone does not solve it: a white mark on a light tab strip is a smudge.
//      The PNGs and .ico stay white-on-transparent, and favicon.svg embeds both
//      renderings for browsers that can follow the chrome colour.
//
// sharp is a devDependency of Astro, so it is present in this checkout; it is
// not a runtime dependency of the site, and nothing in the build imports it.

import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import sharp from 'sharp';

const SRC = process.argv[2] ?? '.icon-src';
const OUT = 'src/site/public';

const ART = {
  icon: join(SRC, 'icon_block_transparent.png'),
  iconOnBlack: join(SRC, 'icon_block.png'),
  logo: join(SRC, 'logo_block_horizontal.png'),
  backdrop: join(SRC, 'Background_block.png'),
};

// The lockup is displayed at most ~420 CSS px wide on the homepage; 880 gives
// it a 2x raster for the retina case without shipping the 1733px original.
const LOGO_WIDTH = 880;

async function raw(path) {
  const { data, info } = await sharp(path).ensureAlpha().raw().toBuffer({ resolveWithObject: true });
  return { data, width: info.width, height: info.height };
}

/** Same as raw(), for an in-memory PNG buffer. */
async function rawBuffer(buf) {
  const { data, info } = await sharp(buf).ensureAlpha().raw().toBuffer({ resolveWithObject: true });
  return { data, width: info.width, height: info.height };
}

/** Bounding box of everything with more than `threshold` alpha. */
function alphaBox({ data, width, height }, threshold = 8) {
  let minX = width;
  let minY = height;
  let maxX = -1;
  let maxY = -1;
  for (let y = 0; y < height; y += 1) {
    for (let x = 0; x < width; x += 1) {
      if (data[(y * width + x) * 4 + 3] > threshold) {
        if (x < minX) minX = x;
        if (x > maxX) maxX = x;
        if (y < minY) minY = y;
        if (y > maxY) maxY = y;
      }
    }
  }
  if (maxX < 0) throw new Error('image is fully transparent');
  return { left: minX, top: minY, width: maxX - minX + 1, height: maxY - minY + 1 };
}

/**
 * Turn white-on-black artwork into white-on-transparent.
 *
 * The drawing is additive: every pixel is the light it adds to a black canvas.
 * So the alpha is the brightest channel, and the colour is the pixel divided by
 * that alpha. Using luminance instead would read the orange nodes (dark,
 * saturated) as half-transparent yellow.
 */
function unkeyBlack({ data, width, height }) {
  const out = Buffer.alloc(width * height * 4);
  for (let i = 0; i < data.length; i += 4) {
    const r = data[i];
    const g = data[i + 1];
    const b = data[i + 2];
    const m = Math.max(r, g, b);
    if (m === 0) continue;
    const a = m / 255;
    out[i] = Math.min(255, Math.round(r / a));
    out[i + 1] = Math.min(255, Math.round(g / a));
    out[i + 2] = Math.min(255, Math.round(b / a));
    out[i + 3] = m;
  }
  return { data: out, width, height };
}

/**
 * Recolour the keyed lockup for light backgrounds.
 *
 * The mark is white light plus orange nodes. Inverting everything would turn
 * the nodes blue, so only the achromatic part is remapped -- white to the ink
 * colour used by --fg, mid greys to mid tones -- while saturated pixels keep
 * their hue.
 */
function inkify({ data, width, height }) {
  const ink = [0x14, 0x18, 0x1d];
  const out = Buffer.from(data);
  for (let i = 0; i < out.length; i += 4) {
    const r = out[i];
    const g = out[i + 1];
    const b = out[i + 2];
    const max = Math.max(r, g, b);
    if (max === 0) continue;
    const sat = (max - Math.min(r, g, b)) / max;
    if (sat >= 0.2) continue;
    const lum = (0.2126 * r + 0.7152 * g + 0.0722 * b) / 255;
    const t = 1 - lum; // white -> 0 (ink), black -> 1 (paper)
    out[i] = Math.round(ink[0] + (255 - ink[0]) * t);
    out[i + 1] = Math.round(ink[1] + (255 - ink[1]) * t);
    out[i + 2] = Math.round(ink[2] + (255 - ink[2]) * t);
  }
  return { data: out, width, height };
}

const toPng = (img, { palette = false } = {}) => {
  const pipeline = sharp(img.data, { raw: { width: img.width, height: img.height, channels: 4 } });
  return pipeline.png(
    palette ? { compressionLevel: 9, palette: true, quality: 95, effort: 10, colours: 128 } : { compressionLevel: 9 }
  );
};

/**
 * Square icon with the mark centred and `inset` of the canvas left empty.
 *
 * `plate` fills the empty area. It has to be an opaque colour when the result
 * must have no alpha at all: sharp applies `flatten()` *before* `extend()`
 * regardless of where it appears in the chain, so flattening afterwards leaves
 * the padding transparent again. Painting the plate during `extend` avoids
 * relying on that ordering.
 */
function squareIcon(source, size, inset, plate = { r: 0, g: 0, b: 0, alpha: 0 }) {
  const box = alphaBox(source);
  const inner = Math.round(size * (1 - inset * 2));
  const pad = Math.round((size - inner) / 2);
  return sharp(source.data, { raw: { width: source.width, height: source.height, channels: 4 } })
    .extract(box)
    .resize(inner, inner, { fit: 'contain', background: plate })
    .extend({
      top: pad,
      bottom: size - inner - pad,
      left: pad,
      right: size - inner - pad,
      background: plate,
    })
    .png({ compressionLevel: 9 });
}

/**
 * Pack PNG frames into an .ico.
 *
 * Browsers still ask for /favicon.ico whether or not the page links it, and a
 * 404 there shows up as a broken tab in every network log. Vista-era ICO files
 * may carry PNG payloads directly, which is what this emits.
 */
function ico(frames) {
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0); // reserved
  header.writeUInt16LE(1, 2); // type: icon
  header.writeUInt16LE(frames.length, 4);

  const entries = Buffer.alloc(16 * frames.length);
  let offset = header.length + entries.length;
  frames.forEach(({ size, png }, i) => {
    const e = i * 16;
    entries.writeUInt8(size >= 256 ? 0 : size, e);
    entries.writeUInt8(size >= 256 ? 0 : size, e + 1);
    entries.writeUInt8(0, e + 2); // palette size
    entries.writeUInt8(0, e + 3); // reserved
    entries.writeUInt16LE(1, e + 4); // colour planes
    entries.writeUInt16LE(32, e + 6); // bits per pixel
    entries.writeUInt32LE(png.length, e + 8);
    entries.writeUInt32LE(offset, e + 12);
    offset += png.length;
  });

  return Buffer.concat([header, entries, ...frames.map((f) => f.png)]);
}

const iconSource = unkeyBlack(await raw(ART.icon));
const logoSource = unkeyBlack(await raw(ART.logo));

// --- Browser tab -----------------------------------------------------------
// The transparent artwork, exactly as drawn: no plate behind it.
//
// Transparency alone is not enough at tab size. The mark is white light, so on
// a light tab strip it is nearly invisible -- the 16px version reads as a pale
// smudge. The PNG and .ico files stay white-on-transparent (that is what dark
// chrome, and the dark theme this site offers, want), and an SVG favicon with a
// prefers-color-scheme rule supplies the ink version on light chrome. Browsers
// that do not support SVG favicons fall back to the PNGs, which is the old
// behaviour rather than a regression.
const tab32 = await squareIcon(iconSource, 32, 0.02).toBuffer();
const tab16 = await squareIcon(iconSource, 16, 0.02).toBuffer();
const tab48 = await squareIcon(iconSource, 48, 0.02).toBuffer();
writeFileSync(join(OUT, 'favicon-32.png'), tab32);
writeFileSync(join(OUT, 'favicon-16.png'), tab16);
writeFileSync(
  join(OUT, 'favicon.ico'),
  ico([
    { size: 16, png: tab16 },
    { size: 32, png: tab32 },
    { size: 48, png: tab48 },
  ])
);
console.log(`favicon-16.png, favicon-32.png, favicon.ico`);

// An SVG favicon lets the tab icon follow the browser chrome instead of the
// page: the same artwork, keyed twice (light mark for dark chrome, ink mark for
// light chrome), each embedded as a base64 PNG and toggled by a media query.
//
// The alternative -- inlining SVG paths -- would mean hand-tracing the mark, and
// a traced copy that drifts from the PSD is worse than no SVG. Embedding the
// raster keeps the icon pixel-identical to the PNGs while still adapting.
const tabSvg = (dark, light) => `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">
  <style>
    /* Chrome picks the variant from the browser UI colour, not the page theme. */
    .on-light { display: none; }
    @media (prefers-color-scheme: light) {
      .on-dark { display: none; }
      .on-light { display: inline; }
    }
  </style>
  <image class="on-dark" width="32" height="32" href="data:image/png;base64,${dark}"/>
  <image class="on-light" width="32" height="32" href="data:image/png;base64,${light}"/>
</svg>
`;

const inkedTab = inkify(await rawBuffer(tab32));
const tabInk = await toPng(inkedTab).toBuffer();
writeFileSync(
  join(OUT, 'favicon.svg'),
  tabSvg(tab32.toString('base64'), tabInk.toString('base64'))
);
console.log(`favicon.svg`);

// --- Touch icon ------------------------------------------------------------
// iOS composites a transparent touch icon onto black, and "Add to Home Screen"
// is the one place the mark shows up at large size. Ship the artwork that was
// drawn on black instead of the keyed one, so what the OS paints and what the
// designer approved are the same pixels.
//
// Opaque artwork quantises to a 128-colour palette with no visible banding,
// which is the difference between a 34 KiB icon and a 3 KiB one; the build-size
// guard is what makes that worth doing.
const touch = await squareIcon(await raw(ART.iconOnBlack), 180, 0.08, { r: 0x0b, g: 0x0b, b: 0x0b, alpha: 1 })
  .removeAlpha()
  .png({ compressionLevel: 9, palette: true, quality: 92, effort: 10, colours: 128 })
  .toBuffer();
writeFileSync(join(OUT, 'apple-touch-icon.png'), touch);
console.log(`apple-touch-icon.png${' '.repeat(10)} ${(touch.length / 1024).toFixed(1)} KiB`);

// --- Homepage lockup -------------------------------------------------------
const logoBox = alphaBox(logoSource);
const logoHeight = Math.round((LOGO_WIDTH * logoBox.height) / logoBox.width);
const logoBase = sharp(logoSource.data, {
  raw: { width: logoSource.width, height: logoSource.height, channels: 4 },
})
  .extract(logoBox)
  .resize(LOGO_WIDTH, logoHeight, { fit: 'fill' });

const onDark = await logoBase.clone().png({ compressionLevel: 9, palette: true, quality: 95, effort: 10 }).toBuffer();
writeFileSync(join(OUT, 'logo/logo-on-dark.png'), onDark);
console.log(`logo/logo-on-dark.png${' '.repeat(9)} ${(onDark.length / 1024).toFixed(1)} KiB`);

const inked = inkify({
  data: await logoBase.clone().ensureAlpha().raw().toBuffer(),
  width: LOGO_WIDTH,
  height: logoHeight,
});
const onLight = await toPng(inked, { palette: true }).toBuffer();
writeFileSync(join(OUT, 'logo/logo-on-light.png'), onLight);
console.log(`logo/logo-on-light.png${' '.repeat(8)} ${(onLight.length / 1024).toFixed(1)} KiB`);

// --- Link preview ----------------------------------------------------------
// 1200x630 is the size every chat client crops towards. The backdrop is 16:9,
// so it is trimmed vertically; the lockup is centred and stays clear of the crop.
const og = await sharp(ART.backdrop)
  .resize({ width: 1200 })
  .extract({ left: 0, top: 0, width: 1200, height: 630 })
  .jpeg({ quality: 86, mozjpeg: true })
  .toBuffer();
writeFileSync(join(OUT, 'og-image.jpg'), og);
console.log(`og-image.jpg${' '.repeat(17)} ${(og.length / 1024).toFixed(1)} KiB`);

// Report the numbers the page markup has to agree with.
const meta = await sharp(join(OUT, 'logo/logo-on-dark.png')).metadata();
console.log(`\nlogo intrinsic size: ${meta.width}x${meta.height}`);
console.log(`source artwork: ${fileURLToPath(new URL(`../${SRC}`, import.meta.url))}`);
