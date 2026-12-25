/**
 * WHAT A SCREENSHOT GIVES AWAY, found in the words read from it. Pure code, no browser and no network, so the page
 * (/tools/hide-secrets-in-screenshot), the command line tool and the tests all run exactly this.
 *
 * It works line by line on words that carry their place in the picture. A find is the smallest stretch of a line that is
 * the secret itself: in `OPENAI_API_KEY=sk-proj-...` the name stays readable and only the value is covered, because the
 * person (or the assistant) who gets the picture still has to understand it. The same value gets the same label
 * everywhere (`[EMAIL_1]` twice is one address), so a log stays followable with nothing private in it.
 *
 * The words come from a text reader, which misreads a letter now and then. So a rule never asks for an exact length or
 * checksum where a near miss would leave a real key in the picture; what is asked is what keeps ordinary text out.
 */
export const SECRET_KINDS = {
    key: { label: "API_KEY", name: "API key or token" },
    password: { label: "PASSWORD", name: "Password or secret" },
    database: { label: "LOGIN", name: "Login in a web address" },
    email: { label: "EMAIL", name: "Email address" },
    phone: { label: "PHONE", name: "Phone number" },
    card: { label: "CARD", name: "Card number" },
    iban: { label: "IBAN", name: "Bank account" },
    id: { label: "ID_NUMBER", name: "Social security number" },
    ip: { label: "IP", name: "IP address" },
    user: { label: "USER", name: "User name in a path" },
    hidden: { label: "HIDDEN", name: "Covered by you" },
};
/** Every match of a pattern; the first group is the secret, or the whole match where there is no group. */
function each(kind, pattern, keep = () => true) {
    return (text) => {
        const hits = [];
        for (const match of text.matchAll(pattern)) {
            const value = match[1] ?? match[0];
            const from = match.index + (match[1] === undefined ? 0 : match[0].lastIndexOf(match[1]));
            if (value && keep(value, match))
                hits.push({ kind, from, to: from + value.length });
        }
        return hits;
    };
}
const digits = (value) => value.replace(/\D/g, "");
export function luhn(number) {
    if (!/^\d+$/.test(number) || /^(\d)\1+$/.test(number))
        return false;
    let sum = 0;
    [...number].reverse().forEach((digit, index) => {
        const value = Number(digit) * (index % 2 ? 2 : 1);
        sum += value > 9 ? value - 9 : value;
    });
    return sum % 10 === 0;
}
function ibanHolds(value) {
    const code = value.replace(/\s/g, "").toUpperCase();
    if (code.length < 15 || code.length > 34)
        return false;
    const number = [...(code.slice(4) + code.slice(0, 4))].map((char) => (/[A-Z]/.test(char) ? String(char.charCodeAt(0) - 55) : char)).join("");
    let rest = 0;
    for (const digit of number)
        rest = (rest * 10 + Number(digit)) % 97;
    return rest === 1;
}
/** How mixed a string is, in bits per character: a random key is above 3.4, a word or a name well under it. */
export function mixed(value) {
    const counts = new Map();
    for (const char of value)
        counts.set(char, (counts.get(char) ?? 0) + 1);
    return [...counts.values()].reduce((sum, count) => sum - (count / value.length) * Math.log2(count / value.length), 0);
}
/** Values that stand where a secret would, and are none: a placeholder, a reference, a word of an interface. */
const NOT_A_SECRET = /^(?:true|false|null|none|nil|undefined|required|optional|missing|invalid|empty|unset|hidden|redacted|string|str|number|expired|expires?|changed?|updated?|is|not|was|must|the|and|or|for|to|too|your|please|enter|forgot|reset|show|hide|confirm|new|old|weak|strong|incorrect|wrong|authentication|authorization|bearer|basic|\*+|[•●·.xX_-]+|x{3,}.*|\$.*|process\..*|os\..*|env\..*|import\..*|config\..*|settings\..*|<.*|\{.*|\[.*|%.*|your[-_].*|my[-_]?(?:key|token|password|secret)|changeme|example|placeholder)[.,;:!?)}\]]*$/i;
/** Letters and digits in no order that a word has. */
const looksRandom = (value) => /\d/.test(value) && /[A-Za-z]/.test(value) && mixed(value) >= 3.3;
/** Keys that say themselves whose they are, by the first letters their maker gives every one of them. */
/* `~` stands for an underscore the reader may have taken for a space, a dash, or both. */
const NAMED_KEYS = [
    "[spr]k~(?:live|test)~?\\w{6,}", "sk[-_ ](?:proj|ant|or|svcacct|admin)[-_ ]?[\\w@®-]{2,}", "sk-\\w{16,}", "whsec~[\\w+/=]{4,}",
    "gh[pousr]~\\w{6,}", "github~pat~\\w{12,}", "glpat[-_ ][\\w-]{8,}", "(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{10,}",
    "AIza[\\w@®©&-]{20,}", "ya29\\.[\\w-]{10,}", "GOCSPX-[\\w-]{10,}", "xox[abeoprs]-[\\w-]{8,}", "xapp-[\\w-]{8,}",
    "npm~\\w{12,}", "pypi-\\w{16,}", "hf~\\w{12,}", "gsk~\\w{12,}", "xai-\\w{16,}", "pplx-\\w{16,}", "r8~\\w{12,}", "nvapi-[\\w-]{16,}",
    "SG\\.[\\w-]{10,}\\.?[\\w-]*", "re_\\w{16,}", "key-[0-9a-f]{20,}", "do[opr]~v1~\\w{16,}", "shp(?:at|ca|pa|ss)~\\w{16,}", "sq0\\w{3}-[\\w-]{12,}",
    "lin~api~\\w{12,}", "sbp~\\w{16,}", "sb~(?:secret|publishable)~\\w{10,}", "vc[pk]~\\w{16,}", "napi~\\w{16,}", "figd~[\\w-]{16,}", "ntn~\\w{16,}", "secret_\\w{20,}", "tvly-\\w{12,}",
    "dapi[0-9a-f]{20,}", "phc~\\w{20,}", "sntry[su]~\\w{12,}", "AGE-SECRET-KEY-\\w{10,}",
].join("|").replaceAll("~", "[-_ ]{1,2}");
const SECRET_NAME = "(?:api|access|auth|private|secret|signing|encryption|service|client|session|refresh|webhook|deploy|bot)?[-_ ]?(?:key|token|secret|password|passwd|passphrase|pwd|credentials?|pat)";
const RULES = [
    // A login inside a web address or a connection string: what stands between :// and @, with the host it opens.
    each("database", /\b[a-z][a-z0-9+.-]{1,20}:\/\/([^\s/@:"'<>]{1,80}:[^\s@"'<>]{1,120}@[^\s/:"'<>?]+(?::\d+)?)/gi),
    each("key", /-{4,5}\s?BEGIN [A-Z ]*PRIVATE KEY\s?-{4,5}\s*(\S{10,}.*)$/g),
    each("key", new RegExp(`(?<![A-Za-z0-9])(?:${NAMED_KEYS})`, "g"), (value) => !/^[a-z]+(?:[-_ ][a-z]+)*$/.test(value) && (!/\s/.test(value) || looksRandom(value.replace(/^.*\s/, "")))),
    // A signed web token: two or three long parts, the first of which always starts with eyJ.
    each("key", /(?<![A-Za-z0-9])ey[JIl][\w-]{8,}(?:[\]|]?\s?\.\s?[\w@-]{6,}){0,2}/g),
    each("key", /\b(?:Bearer|Basic|Token)\s+([\w.~+/=-]{12,})/g, (value) => /\d|[a-z][A-Z]/.test(value)),
    // A secret in a web address: ?token=... or &sig=...
    each("key", /[?&](?:access_token|token|key|api_key|apikey|sig|signature|secret|password|auth|code)=([^\s&"'<>]{8,})/gi),
    // NAME_KEY=value and "password": "value". The name stays, the value goes.
    (text) => {
        const hits = [];
        const named = new RegExp(`([\\w.$-]*${SECRET_NAME}[\\w.]*)(["'\`]?\\s?[:=]\\s?["'\`]?|\\s["'\`])([^\\s"'\`,;]{4,})`, "gi");
        for (const match of text.matchAll(named)) {
            const [whole, name, , value] = match;
            if (NOT_A_SECRET.test(value) || /^(?:https?|file|postgres\w*|mysql|redis\w*|mongodb\S*|amqps?):\/\//i.test(value))
                continue;
            const password = /pass|pwd/i.test(name);
            // "primary_key: customer_id", "key: name" and "token: string" are about code, not secrets.
            if (!password && !/\d/.test(value) && mixed(value) < 3.6)
                continue;
            if (!password && /(?:primary|foreign|sort|cache|partition|public|i18n|object|react|row|unique)[-_ ]?key/i.test(name))
                continue;
            const from = match.index + whole.length - value.length;
            hits.push({ kind: password ? "password" : "key", from, to: from + value.length });
        }
        return hits;
    },
    // A settings line whose value the reader cut in two: SMTP_PASSWORD=T roub4dor. Its whole rest is the value.
    each("password", /^[A-Z][A-Z0-9_]*(?:PASS(?:WORD|WD)?|PWD|SECRET)=([^\s"'`]{1,3}\s[^\s"'`]{4,})$/g),
    // A flag of a command: --password hunter2, -p hunter2 is left to the reader (it is a port as often).
    each("password", /--?(?:password|passwd|pass|token|secret|api-?key)[ =]([^\s"'`-][^\s"'`]{3,})/gi, (value) => !NOT_A_SECRET.test(value)),
    // The reader takes @ for ® now and then, and can leave a gap before the ending.
    each("email", /(?:[\w%+-]+\s(?=\.)|[a-z][\w%+-]*\.\s(?=[a-z][\w.%+-]*[@®©]))?[\w.%+-]+\s?[@®©]{1,2}\s?(?:(?:[\w\u2014-]+\.)+\d?[A-Za-z]{2,}|[\w\u2014-]+\.\s[a-z]{2,6}\b|[\w-]+\s(?:com|org|net|io|dev|app|co|ai|test|local)\b)/g, (value) => !/@\d+x\.|\.(?:png|jpe?g|webp|svg|gif)$/i.test(value)),
    // An address whose @ the reader took for a letter: a name that says it is one, and a value with an ending.
    each("email", /\b\w*e-?mail\w*["'`]?\s?[:=]\s?["'`]?([\w%+-]+(?:\.[\w-]+)*\.(?:com|org|net|io|dev|co|ai|test|local|de|nl|fr|uk|eu))\b(?![\w/(.])/gi, (value) => value.length > 11),
    each("iban", /\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,4})?\b/g, ibanHolds),
    // In a card's own groups or in none: any thirteen digits in a row pass its checksum one time in ten.
    each("card", /(?<![\w.+]|\d[ -])(?:(?:\d{4}[ -]?){3}\d{1,7}|\d{4}[ -]?\d{6}[ -]?\d{5}|\d{13,19})(?!\w|[.-]\d)/g, (value) => luhn(digits(value))),
    each("id", /(?<![\w-])(?!000|666|9)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\w-])/g),
    // Local addresses that every machine has are left alone.
    // One of its four numbers may be too large: a digit read twice. A browser's version (Chrome/159.0.7827.53) is none.
    each("ip", /(?<![\w.]|[A-Za-z]\/|\bv)(?:\d{1,4}\s?\.){3}\d{1,4}(?![\w.]*\d)/g, (value) => value.split(".").filter((part) => Number(part) > 255).length <= 1 && !/\.0\.\d{4}\./.test(value) && !/^(?:127\.0\.0\.1|0\.0\.0\.0|255\.255\.|1\.0\.0\.0)/.test(value)),
    each("ip", /(?<![\w:])(?:[0-9a-f]{1,4}:){3,7}(?::?[0-9a-f]{1,4}){1,5}(?![\w:])/gi, (value) => (value.match(/:/g)?.length ?? 0) >= 4 && !/^(?:\d{1,2}:){2,}\d{1,2}$/.test(value)),
    // With its country code, in whatever groups it is written.
    each("phone", /(?<![\w.])\+\s?\d{1,3}(?:[ .-]?\(?\d{1,5}\)?){2,5}(?![\w.-]*\d)/g, (value) => digits(value).length >= 8 && digits(value).length <= 15),
    each("phone", /(?<![\w.:/#-])(?:\+\s?\d{1,3}[ .-]?)?(?:\(\d{1,4}\)[ .-]?)?\d{2,5}(?:[ .-]\d{2,5}){1,4}(?![\w:/%]|[.-]\d)/g, (value) => {
        const count = digits(value).length;
        if (count < 8 || count > 15 || /^\d{4}[-. ]\d{2}[-. ]\d{2}/.test(value) || /^\d{1,2}[-. ]\d{1,2}[-. ]\d{4}/.test(value))
            return false;
        // Without a country code or an area in brackets, it has to be written like a telephone number: 555-014-8920.
        return /^\+|\(/.test(value) || /^\d{3}[-. ]\d{3}[-. ]\d{4}$/.test(value) || /^0\d{1,4}[ -]\d{2,4}(?:[ -]\d{2,4}){1,3}$/.test(value);
    }),
    each("user", /(?:\/Users\/|\/home\/|[A-Z]:\\Users\\)([^\s/\\"':<>]{2,32})/g, (value) => !/^(?:shared|public|default|runner|ubuntu|ec2-user|node|user|username|root|app|vscode|you|name)$/i.test(value)),
    // Anything else that is long and random: letters and digits in no order that a word or a file has.
    each("key", /(?<![\w./\\-])[A-Za-z0-9_+=@®©-]{24,}(?![\w/\\])/g, (value) => {
        if (!looksRandom(value) || /^[0-9a-f]{7,40}$/.test(value) || /^[0-9a-f]{8}-[0-9a-f]{4}-/i.test(value))
            return false;
        const changes = value.match(/[a-z][A-Z0-9]|[A-Z][a-z0-9]|\d[A-Za-z]/g)?.length ?? 0;
        return changes >= value.length / 5 && !/^[a-z0-9]+(?:[-_][a-z0-9]{1,12}){2,}$/.test(value);
    }),
];
/** The line as it reads, and where every character of it stands in the picture. */
function lay(line) {
    let text = "";
    const at = [];
    line.words.forEach((word, index) => {
        if (text) {
            text += " ";
            at.push({ word: -1, char: 0 });
        }
        [...word.text].forEach((char, place) => {
            for (let unit = 0; unit < char.length; unit++)
                at.push({ word: index, char: place });
            text += char;
        });
    });
    return { text, at };
}
/** The height the letters of a line really have: one word read too flat must not leave the top of a secret standing. */
function tall(line) {
    const middle = (values) => values.sort((a, b) => a - b)[Math.floor(values.length / 2)];
    return { top: middle(line.words.map(({ box }) => box.y)), bottom: middle(line.words.map(({ box }) => box.y + box.h)) };
}
/** The part of a word from one character to another: from its letters where the reader gave them, else by even widths. */
function part(word, first, last) {
    const length = [...word.text].length;
    if (first === 0 && last === length - 1)
        return word.box;
    if (word.chars?.length === length) {
        const a = word.chars[first].box, b = word.chars[last].box;
        const x = Math.min(a.x, b.x);
        return { x, y: word.box.y, w: Math.max(a.x + a.w, b.x + b.w) - x, h: word.box.h };
    }
    const step = word.box.w / length;
    return { x: word.box.x + first * step, y: word.box.y, w: (last - first + 1) * step, h: word.box.h };
}
const union = (a, b) => {
    const x = Math.min(a.x, b.x), y = Math.min(a.y, b.y);
    return { x, y, w: Math.max(a.x + a.w, b.x + b.w) - x, h: Math.max(a.y + a.h, b.y + b.h) - y };
};
/** Two readings of one value: a reader takes an l for a 1 in one place and not in the other. */
function same(a, b) {
    if (a === b)
        return true;
    if (Math.min(a.length, b.length) < 12 || Math.abs(a.length - b.length) > 1)
        return false;
    const row = Array.from({ length: b.length + 1 }, (_, index) => index);
    for (let i = 1; i <= a.length; i++) {
        let before = row[0];
        row[0] = i;
        for (let j = 1; j <= b.length; j++) {
            const kept = row[j];
            row[j] = Math.min(row[j] + 1, row[j - 1] + 1, before + (a[i - 1] === b[j - 1] ? 0 : 1));
            before = kept;
        }
    }
    return row[b.length] <= Math.max(1, Math.floor(a.length / 14));
}
const plain = (value) => value.replace(/\s/g, "").toLowerCase();
/** The word right behind a place in a line, where it is made of a key's letters. */
const after = (text, to) => /^\s([\w+/=-]{2,})/.exec(text.slice(to))?.[1];
/** How much of `a` lies under `b`, 0 to 1. */
function under(a, b) {
    const w = Math.min(a.x + a.w, b.x + b.w) - Math.max(a.x, b.x), h = Math.min(a.y + a.h, b.y + b.h) - Math.max(a.y, b.y);
    return w > 0 && h > 0 ? (w * h) / Math.max(1, a.w * a.h) : 0;
}
/**
 * The finds of one or more readings of the same picture. One reading misses a word that another gets, so whatever any of
 * them finds is covered; a place found twice is one find, as large as the larger of the two.
 */
export function findSecrets(...readings) {
    const found = [];
    const known = [];
    for (const lines of readings) {
        const before = found.length;
        let keyBlock = 0;
        for (const line of lines) {
            const { text, at } = lay(line);
            if (!text)
                continue;
            const taken = new Uint8Array(text.length);
            const hits = [];
            // The lines under BEGIN PRIVATE KEY are the key, up to its END.
            if (/BEGIN [A-Z ]*PRIVATE KEY/.test(text))
                keyBlock = 60;
            else if (/END [A-Z ]*PRIVATE KEY/.test(text))
                keyBlock = 0;
            else if (keyBlock > 0) {
                keyBlock--;
                if (/^[\w+/= ]{8,}$/.test(text))
                    hits.push({ kind: "key", from: 0, to: text.length });
                else
                    keyBlock = 0;
            }
            const take = (hit) => {
                let { from, to } = hit;
                // A letter read as a bracket or an @ must not leave the end of a key standing: a key goes on to the end of its word.
                if (hit.kind === "key") {
                    const wordEnd = () => { while (to < text.length && !/[\s"'`&,;<>]/.test(text[to]) && !/^@[\w-]+\.[a-z]{2,}/i.test(text.slice(to)))
                        to++; };
                    wordEnd();
                    // The reader puts a gap in the middle of a long key: what stands right behind it and is as random belongs to it.
                    for (let next = after(text, to); next; next = after(text, to)) {
                        const here = line.words[at[to - 1].word], there = line.words[at[to + 1].word], letter = here.box.w / Math.max(1, here.text.length);
                        const gap = (there.box.x - here.box.x - here.box.w) / letter;
                        if (gap > 1.6 || !(looksRandom(next) || (gap < 1.2 && /[a-z][A-Z]|\d[A-Za-z]|[A-Za-z]\d/.test(next))))
                            break;
                        to += 1 + next.length;
                        wordEnd();
                    }
                    while (from > 0 && /[\w@®.-]/.test(text[from - 1]) && !/^[\w.]*\/\//.test(text))
                        from--;
                }
                // A password may end in a mark; anything else that ends in one ends the sentence.
                const closing = hit.kind === "password" ? /[,;"'`\s]/ : /[.,;:!?)}\]"'`\s]/;
                while (to > from + 1 && closing.test(text[to - 1]))
                    to--;
                while (from < to - 1 && /[("'`[{\s]/.test(text[from]))
                    from++;
                if (taken.subarray(from, to).some(Boolean))
                    return;
                taken.fill(1, from, to);
                // One bar over a number written in groups, not a bar for each of them.
                let box = null;
                for (let start = from; start < to;) {
                    if (at[start].word < 0) {
                        start++;
                        continue;
                    }
                    let end = start;
                    while (end + 1 < to && at[end + 1].word === at[start].word)
                        end++;
                    const piece = part(line.words[at[start].word], at[start].char, at[end].char);
                    box = box ? union(box, piece) : piece;
                    start = end + 1;
                }
                if (!box)
                    return;
                const { top, bottom } = tall(line);
                box = union(box, { x: box.x, y: top, w: box.w, h: bottom - top });
                const twin = found.slice(0, before).find((one) => under(box, one.box) > 0.6 || under(one.box, box) > 0.6);
                if (twin) {
                    twin.box = union(twin.box, box);
                    return;
                }
                const value = text.slice(from, to), key = plain(value);
                let entry = known.find((one) => one.kind === hit.kind && same(one.value, key));
                if (!entry) {
                    entry = { kind: hit.kind, value: key, label: `${SECRET_KINDS[hit.kind].label}_${known.filter((one) => one.kind === hit.kind).length + 1}` };
                    known.push(entry);
                }
                found.push({ kind: hit.kind, label: entry.label, value, box });
            };
            hits.forEach(take);
            // Each rule sees what the ones before it left, so none reaches across a place that is covered already.
            for (const rule of RULES)
                rule([...text].length === text.length ? text.replace(/./g, (char, place) => (taken[place] ? "\u0001" : char)) : text).forEach(take);
        }
    }
    return found;
}
/**
 * The words of the picture as text, with every covered place in it replaced by its label: what an assistant can read
 * instead of the picture. It goes by place, not by value: a letter that is covered in the picture is never in the text,
 * whichever reading or person covered it.
 */
export function safeText(lines, covered) {
    const lefts = lines.filter((line) => line.words.length).map((line) => line.words[0].box.x);
    const left = lefts.length ? Math.min(...lefts) : 0;
    return lines.map((line) => {
        const first = line.words[0];
        if (!first)
            return "";
        let text = "", last = null;
        line.words.forEach((word, index) => {
            if (index && last === null)
                text += " ";
            let gap = index > 0 && last !== null;
            [...word.text].forEach((char, place) => {
                const letter = part(word, place, place);
                const cover = covered.find(({ box }) => under({ ...letter, y: letter.y + letter.h * 0.3, h: letter.h * 0.4 }, box) > 0.34);
                if (cover) {
                    if (last !== cover.label)
                        text += `${gap ? " " : ""}[${cover.label}]`;
                    last = cover.label;
                }
                else {
                    text += (gap ? " " : "") + char;
                    last = null;
                }
                gap = false;
            });
        });
        const wide = first.box.w / Math.max(1, first.text.length);
        return " ".repeat(Math.max(0, Math.min(40, Math.round((first.box.x - left) / Math.max(4, wide))))) + text;
    }).join("\n").trim();
}
