/** How much larger the reader gets the picture: it reads letters of about 30 pixels best, and a screen's are 10 to 16. */
export function readingScale(width, height) {
    const wanted = Math.max(width, height) > 2400 ? 1.5 : Math.max(width, height) > 1700 ? 2 : 3;
    // A phone or a small laptop has to hold the enlarged picture too.
    return Math.max(1, Math.min(wanted, Math.sqrt(16_000_000 / (width * height))));
}
const CELL = 24;
/**
 * Dark letters on white, whatever the colours were. A screenshot mixes a light page, a dark terminal and coloured code,
 * and a reader that is told one of them misses the others. So every small square finds its own background (the colour
 * most of the pixels around it have) and each pixel becomes its distance from that.
 */
export function inkOnly({ width, height, data }) {
    const columns = Math.ceil(width / CELL), rows = Math.ceil(height / CELL), BINS = 32;
    const counts = new Uint32Array(columns * rows * BINS), sums = new Float64Array(columns * rows * BINS * 3);
    for (let y = 0; y < height; y++)
        for (let x = 0; x < width; x++) {
            const i = (y * width + x) * 4, light = (data[i] * 54 + data[i + 1] * 183 + data[i + 2] * 19) >> 8;
            const bin = (Math.floor(y / CELL) * columns + Math.floor(x / CELL)) * BINS + (light >> 3);
            counts[bin]++;
            sums[bin * 3] += data[i];
            sums[bin * 3 + 1] += data[i + 1];
            sums[bin * 3 + 2] += data[i + 2];
        }
    const grounds = new Float32Array(columns * rows * 3);
    for (let row = 0; row < rows; row++)
        for (let column = 0; column < columns; column++) {
            let best = 0, most = -1;
            for (let bin = 0; bin < BINS; bin++) {
                let count = 0;
                for (let r = Math.max(0, row - 1); r <= Math.min(rows - 1, row + 1); r++)
                    for (let c = Math.max(0, column - 1); c <= Math.min(columns - 1, column + 1); c++)
                        count += counts[(r * columns + c) * BINS + bin] * (r === row && c === column ? 3 : 1);
                if (count > most) {
                    most = count;
                    best = bin;
                }
            }
            let n = 0, red = 0, green = 0, blue = 0;
            for (let r = Math.max(0, row - 1); r <= Math.min(rows - 1, row + 1); r++)
                for (let c = Math.max(0, column - 1); c <= Math.min(columns - 1, column + 1); c++) {
                    const at = (r * columns + c) * BINS + best;
                    n += counts[at];
                    red += sums[at * 3];
                    green += sums[at * 3 + 1];
                    blue += sums[at * 3 + 2];
                }
            const to = (row * columns + column) * 3;
            grounds[to] = red / n;
            grounds[to + 1] = green / n;
            grounds[to + 2] = blue / n;
        }
    const out = new Uint8ClampedArray(width * height * 4);
    for (let y = 0; y < height; y++)
        for (let x = 0; x < width; x++) {
            const i = (y * width + x) * 4, g = (Math.floor(y / CELL) * columns + Math.floor(x / CELL)) * 3;
            const far = Math.max(Math.abs(data[i] - grounds[g]), Math.abs(data[i + 1] - grounds[g + 1]), Math.abs(data[i + 2] - grounds[g + 2]));
            // A faint row stripe is no ink; grey text and coloured code are, at full strength.
            out[i] = out[i + 1] = out[i + 2] = 255 - Math.min(255, Math.max(0, far - 14) * 1.9);
            out[i + 3] = 255;
        }
    return out;
}
/**
 * The reader's words as lines of the picture, at the picture's own size. The reader makes blocks of its own and can cut
 * one line of a screen in two (a label and its value far apart), so lines are put together again by height.
 */
export function linesOf(page, scale) {
    const box = ({ x0, y0, x1, y1 }) => ({ x: x0 / scale, y: y0 / scale, w: (x1 - x0) / scale, h: (y1 - y0) / scale });
    const words = (page.blocks ?? []).flatMap((block) => block.paragraphs.flatMap((paragraph) => paragraph.lines.flatMap((line) => line.words)))
        .filter((word) => word.text.trim())
        .map((word) => ({ text: word.text.trim(), box: box(word.bbox), chars: word.symbols?.map((symbol) => ({ text: symbol.text, box: box(symbol.bbox) })) }));
    const lines = [];
    for (const word of words.sort((a, b) => a.box.y + a.box.h / 2 - (b.box.y + b.box.h / 2))) {
        const middle = word.box.y + word.box.h / 2;
        const line = lines.findLast((one) => Math.abs(one.middle - middle) < Math.min(one.height, Math.max(word.box.h, one.height * 0.6)) * 0.5);
        if (line) {
            line.words.push(word);
            line.middle += (middle - line.middle) / line.words.length;
            line.height = Math.max(line.height, word.box.h);
        }
        else
            lines.push({ middle, height: word.box.h, words: [word] });
    }
    return lines.sort((a, b) => a.middle - b.middle).map((line) => ({ words: line.words.sort((a, b) => a.box.x - b.box.x) }));
}
/** The bar over a find: a little larger than its letters, inside the picture. */
export function barOver(box, width, height) {
    const side = Math.max(3, box.h * 0.22), top = Math.max(2, box.h * 0.2);
    const x = Math.max(0, Math.floor(box.x - side)), y = Math.max(0, Math.floor(box.y - top));
    return { x, y, w: Math.min(width - x, Math.ceil(box.w + 2 * side)), h: Math.min(height - y, Math.ceil(box.h + 2 * top)) };
}
export const BAR = "#0B0F19";
export const BAR_WORDS = "#FFFFFF";
/** A solid bar with the label written on it, in the largest letters that fit; no letters where they would be unreadable. */
export function paintBar(pen, bar, label, font = "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace") {
    pen.fillStyle = BAR;
    pen.fillRect(bar.x, bar.y, bar.w, bar.h);
    if (!label)
        return;
    // The whole label where there is room, else without its number's name: [API_KEY_1], KEY 1, 1.
    const [, name, number] = /^(.*)_(\d+)$/.exec(label) ?? [null, label, ""];
    for (const words of [`[${label}]`, `${name}_${number}`, `${name.split("_").pop()}${number}`]) {
        let size = Math.min(bar.h * 0.78, 40);
        pen.font = `600 ${size}px ${font}`;
        const wide = pen.measureText(words).width;
        if (wide > bar.w - 4)
            size *= (bar.w - 4) / wide;
        if (size < Math.max(8, bar.h * 0.42))
            continue;
        pen.font = `600 ${size}px ${font}`;
        pen.fillStyle = BAR_WORDS;
        pen.textAlign = "center";
        pen.textBaseline = "middle";
        pen.fillText(words, bar.x + bar.w / 2, bar.y + bar.h / 2 + size * 0.04);
        return;
    }
}
