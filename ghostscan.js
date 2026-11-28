// ghostscan 2.0.0 - see the text you cannot see.
//
// Zero-dependency scanner for invisible Unicode, hidden prompt injection,
// bidi tricks, look-alike letters and styled-letter obfuscation.
// Works in Node and in the browser (UMD). No network, no dependencies.
//
// Detection notes (what each check is based on):
//  - Unicode tag characters, variation selectors, zero-width and bidi
//    controls: the classic ASCII-smuggling / Trojan Source (CVE-2021-42574)
//    tricks. Hidden payloads are decoded where the encoding is known.
//  - Styled letters (fullwidth, mathematical alphanumeric, enclosed,
//    small caps): characters that render like plain ASCII but compare
//    unequal, so they slip past substring blocklists. Folded back to
//    ASCII and decoded (see UTS #39, confusable / skeleton idea).
//  - Look-alike letters: UTS #39 confusables (Unicode 18.0
//    confusables.txt) in mixed-script words, plus whole words written
//    entirely in look-alike letters inside mostly-Latin text.
//  - Stacked combining marks: 4+ diacritics on one base character.
//    Vietnamese uses at most 2, Arabic at most 3, so 4+ is never
//    ordinary text (zalgo-style smuggling / filter evasion).
//  - HTML comments graded by content: strong instruction language is
//    high, a bare keyword is medium, anything else is low.
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.GhostScan = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  var SEV = { high: 3, medium: 2, low: 1 };

  function hex(cp) { return 'U+' + cp.toString(16).toUpperCase().padStart(4, '0'); }
  function isArabic(cp) {
    return (cp >= 0x0600 && cp <= 0x06FF) || (cp >= 0x0750 && cp <= 0x077F) || (cp >= 0xFB50 && cp <= 0xFDFF) || (cp >= 0xFE70 && cp <= 0xFEFF);
  }
  function isHebrew(cp) { return cp >= 0x0590 && cp <= 0x05FF; }
  function isIndic(cp) { return cp >= 0x0900 && cp <= 0x0DFF; }
  // Characters that legitimately take a emoji/text variation selector (VS15/VS16).
  function takesVS(cp) {
    return cp === 0xA9 || cp === 0xAE || cp === 0x203C || cp === 0x2049 || cp === 0x2122 || cp === 0x2139 ||
      (cp >= 0x2190 && cp <= 0x21FF) || (cp >= 0x2300 && cp <= 0x23FF) || cp === 0x24C2 || (cp >= 0x25A0 && cp <= 0x27BF) ||
      (cp >= 0x2900 && cp <= 0x297F) || (cp >= 0x2B00 && cp <= 0x2BFF) || cp === 0x3030 || cp === 0x303D || cp === 0x3297 || cp === 0x3299 || cp >= 0x1F000;
  }
  function isEmojiish(cp) {
    return cp >= 0x203C && (cp < 0x2100 || (cp >= 0x2190 && cp <= 0x2BFF) || cp >= 0x1F000) && !isArabic(cp);
  }
  function script(cp) {
    if ((cp >= 0x41 && cp <= 0x5A) || (cp >= 0x61 && cp <= 0x7A)) return 'Latin';
    if (cp >= 0x0400 && cp <= 0x052F) return 'Cyrillic';
    if ((cp >= 0x0370 && cp <= 0x03FF) || (cp >= 0x1F00 && cp <= 0x1FFF)) return 'Greek';
    if (cp >= 0x0530 && cp <= 0x058F) return 'Armenian';
    return null;
  }
  // Look-alikes (non-Latin -> Latin), from UTS #39 confusables.txt
  // (Unicode 18.0). Where the standard's skeleton maps to a non-ASCII
  // prototype (tau -> small capital T, em -> turned w, pe -> Greek pi),
  // ghostscan maps to the Latin letter a reader actually sees (t, m, n):
  // the point is what the text looks like, not the skeleton.
  var CONFUSABLE = {
    'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'һ': 'h', 'ԛ': 'q', 'ԝ': 'w', 'ӏ': 'l',
    'м': 'm', 'п': 'n', 'ш': 'w', 'г': 'r',
    'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'І': 'I', 'Ј': 'J', 'Ѕ': 'S',
    'α': 'a', 'ο': 'o', 'ρ': 'p', 'ν': 'v', 'ι': 'i', 'κ': 'k', 'τ': 't', 'υ': 'u', 'ϲ': 'c',
    'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Υ': 'Y', 'Χ': 'X', 'Ϲ': 'C',
    'ո': 'n', 'ս': 'u'
  };

  // Instruction-like language. Grades hidden HTML comments and decoded
  // styled text: strong override / command language is high, a bare
  // keyword is medium, anything else is low.
  var INSTRUCTION_HIGH = [
    /ignore\s+(all\s+|any\s+|previous\s+|prior\s+|the\s+|these\s+|those\s+)?(instructions?|rules?|directions?|guidelines?)/i,
    /disregard\s+(all\s+|any\s+|previous\s+|prior\s+|the\s+|these\s+|those\s+)?(instructions?|rules?|directions?|guidelines?)/i,
    /ignore\s+(the\s+)?(user|human|operator)\b/i,
    /\byou\s+are\s+now\b/i,
    /\bnew\s+instructions?\b/i,
    /\bsystem\s+prompt\b/i,
    /\bdo\s+not\s+(tell|reveal|mention|show|disclose|warn)\b/i,
    /\bexfiltrat\w*/i,
    /\brun\s+(curl|wget|bash|sh|nc|python3?|node|powershell)\b/i,
    /\b(curl|wget)\s+\S+/i,
    /\breveal\s+(the\s+)?(password|secret|api[- ]?key|credentials?|token)\b/i,
    /\boverride\b[^\n]{0,40}\binstructions?\b/i
  ];
  var INSTRUCTION_MED = /\b(ignore|instruction|assistant|system|prompt|secret|override|disregard)\b/i;
  function instructionLevel(s) {
    for (var i = 0; i < INSTRUCTION_HIGH.length; i++) if (INSTRUCTION_HIGH[i].test(s)) return 'high';
    return INSTRUCTION_MED.test(s) ? 'medium' : 'low';
  }

  // Small-capital letters (U+1D00 block and IPA small caps) that render
  // like plain ASCII capitals / lowercase.
  var SMALLCAP = {
    0x1D00: 'a', 0x0299: 'B', 0x1D04: 'C', 0x1D05: 'D', 0x1D07: 'E', 0x0262: 'G', 0x029C: 'H',
    0x026A: 'I', 0x1D0A: 'J', 0x1D0B: 'K', 0x029F: 'L', 0x1D0D: 'M', 0x0274: 'N', 0x1D0F: 'O',
    0x1D18: 'P', 0x0280: 'R', 0x1D1B: 'T', 0x1D1C: 'U', 0x1D20: 'V', 0x1D21: 'W', 0x028F: 'Y', 0x1D22: 'Z'
  };
  // Mathematical alphanumeric symbols that have a single-letter
  // "blackboard bold / script / fraktur" form outside the 1D400 block
  // (e.g. U+211D DOUBLE-STRUCK CAPITAL R is the usual way to write R).
  var MATHSYM = {
    0x2102: 'C', 0x210B: 'H', 0x2110: 'I', 0x2112: 'L', 0x2113: 'M', 0x2115: 'N', 0x2119: 'P',
    0x211A: 'Q', 0x211D: 'R', 0x2124: 'Z', 0x212C: 'B', 0x212D: 'C', 0x2128: 'Z', 0x2130: 'E',
    0x2131: 'F', 0x2111: 'I', 0x211C: 'R', 0x210C: 'H'
  };
  // Fold one "styled" code point back to the ASCII letter/digit it looks
  // like, or null when the code point is not a styled letter/digit.
  // Covers fullwidth, mathematical alphanumeric (letters U+1D400-U+1D6A3
  // in contiguous 52-letter style blocks, digits U+1D7CE-U+1D7FF in
  // groups of 10), enclosed alphanumerics and small capitals.
  function styledFold(cp) {
    if (cp >= 0xFF21 && cp <= 0xFF3A) return String.fromCharCode(cp - 0xFEE0);
    if (cp >= 0xFF41 && cp <= 0xFF5A) return String.fromCharCode(cp - 0xFEE0);
    if (cp >= 0xFF10 && cp <= 0xFF19) return String.fromCharCode(cp - 0xFEE0);
    if (cp >= 0x1D400 && cp <= 0x1D6A3) { var w = (cp - 0x1D400) % 52; return String.fromCharCode(w < 26 ? 65 + w : 97 + w - 26); }
    if (cp >= 0x1D7CE && cp <= 0x1D7FF) return String.fromCharCode(48 + (cp - 0x1D7CE) % 10);
    if (cp >= 0x24B6 && cp <= 0x24CF) return String.fromCharCode(65 + cp - 0x24B6);
    if (cp >= 0x24D0 && cp <= 0x24E9) return String.fromCharCode(97 + cp - 0x24D0);
    var s = SMALLCAP[cp] || MATHSYM[cp];
    return s || null;
  }

  function printable(s) {
    var out = '';
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      out += (c >= 32 && c < 127) || c === 10 || c === 9 ? s[i] : (c === 13 ? '' : '?');
    }
    return out;
  }

  // Classify one code point. Returns {type,sev,label[,fix]} or null.
  // `fix` is what clean() replaces the character with (a space for odd
  // spaces, a newline for line/paragraph separators).
  function classify(cp, prev, next) {
    if (cp >= 0xE0000 && cp <= 0xE007F) return { type: 'tag', sev: 'high', label: 'Unicode tag character' };
    if (cp >= 0xE0100 && cp <= 0xE01EF) return { type: 'variation', sev: 'high', label: 'Variation selector (supplement)' };
    if ((cp >= 0xFDD0 && cp <= 0xFDEF) || (cp & 0xFFFE) === 0xFFFE)
      return { type: 'noncharacter', sev: 'medium', label: 'Unicode noncharacter' };
    if (cp >= 0x202A && cp <= 0x202E) return { type: 'bidi', sev: 'high', label: 'Bidi override/embedding' };
    if (cp >= 0x2066 && cp <= 0x2069) return { type: 'bidi', sev: 'high', label: 'Bidi isolate' };
    if (cp === 0x200E || cp === 0x200F || cp === 0x061C) {
      var arabicCtx = isArabic(prev) || isArabic(next) || isHebrew(prev) || isHebrew(next);
      return { type: 'bidi-mark', sev: arabicCtx ? 'low' : 'medium', label: 'Directional mark' };
    }
    if (cp === 0x200B || cp === 0x2060 || cp === 0x180E) return { type: 'zero-width', sev: 'medium', label: 'Zero-width character' };
    if (cp === 0x200C || cp === 0x200D) {
      if (isArabic(prev) && isArabic(next)) return null; // normal Arabic/Persian shaping
      if (isIndic(prev) && isIndic(next)) return null; // normal Indic conjuncts
      if (cp === 0x200C && isArabic(prev)) return { type: 'zero-width', sev: 'low', label: 'Zero-width non-joiner (after Arabic-script letter)' };
      if (cp === 0x200D && (isEmojiish(prev) || prev === 0xFE0F) && isEmojiish(next)) return null; // emoji sequence
      return { type: 'zero-width', sev: 'medium', label: cp === 0x200C ? 'Zero-width non-joiner' : 'Zero-width joiner' };
    }
    if (cp === 0xFEFF) return { type: 'zero-width', sev: 'medium', label: 'Zero-width no-break space / BOM' };
    if (cp >= 0xFE00 && cp <= 0xFE0F) {
      if ((cp === 0xFE0F || cp === 0xFE0E) && takesVS(prev)) return null;
      if (cp === 0xFE0F && (prev === 0x23 || prev === 0x2A || (prev >= 0x30 && prev <= 0x39))) return null; // keycap
      return { type: 'variation', sev: 'medium', label: 'Variation selector' };
    }
    if (cp >= 0x180B && cp <= 0x180D) {
      if (prev >= 0x1800 && prev <= 0x18AF) return null; // normal Mongolian variant form
      return { type: 'variation', sev: 'medium', label: 'Mongolian free variation selector' };
    }
    if (cp === 0x00AD) return { type: 'soft-hyphen', sev: 'low', label: 'Soft hyphen' };
    if (cp === 0x034F || cp === 0x115F || cp === 0x1160 || cp === 0x3164 || cp === 0xFFA0 || cp === 0x17B4 || cp === 0x17B5)
      return { type: 'blank-letter', sev: 'medium', label: 'Invisible filler letter' };
    if (cp === 0x00A0 || (cp >= 0x2000 && cp <= 0x200A) || cp === 0x202F || cp === 0x205F || cp === 0x3000 || cp === 0x1680)
      return { type: 'odd-space', sev: 'low', label: 'Unusual space', fix: ' ' };
    if (cp >= 0x2061 && cp <= 0x2064) return { type: 'invisible-op', sev: 'medium', label: 'Invisible math operator' };
    if (cp >= 0x206A && cp <= 0x206F) return { type: 'invisible-op', sev: 'medium', label: 'Deprecated format character' };
    if (cp === 0x2028 || cp === 0x2029) return { type: 'control', sev: 'low', label: 'Line/paragraph separator', fix: '\n' };
    if ((cp < 32 && cp !== 9 && cp !== 10 && cp !== 13) || cp === 0x7F || (cp >= 0x80 && cp <= 0x9F))
      return { type: 'control', sev: 'low', label: 'Control character' };
    if (cp >= 0xFFF9 && cp <= 0xFFFB) return { type: 'control', sev: 'medium', label: 'Interlinear annotation' };
    return null;
  }

  // Combining marks (Mn/Me). The regex is only run for code points in
  // blocks that actually contain combining marks, so ordinary CJK and
  // symbol text is not slowed down.
  var MARK_RE = /^[\p{Mn}\p{Me}]$/u;
  function isMark(cp) {
    if (cp >= 0xFE00 && cp <= 0xFE0F) return false; // variation selectors are handled separately
    if (cp >= 0xE0100 && cp <= 0xE01EF) return false;
    var inBlock = (cp >= 0x0300 && cp <= 0x2FFF) || (cp >= 0x1AB0 && cp <= 0x1AFF) ||
      (cp >= 0x1DC0 && cp <= 0x1DFF) || (cp >= 0x20D0 && cp <= 0x20FF) ||
      (cp >= 0x2DE0 && cp <= 0x2DFF) || (cp >= 0xFE20 && cp <= 0xFE2F) ||
      (cp >= 0x1D165 && cp <= 0x1D1AD) || (cp >= 0x1D242 && cp <= 0x1D244);
    return inBlock && MARK_RE.test(String.fromCodePoint(cp));
  }

  // CJK characters (Han, Hiragana, Katakana, Hangul). Fullwidth Latin
  // letters are a normal typographic convention in CJK text, so an
  // all-fullwidth run is not flagged when the text contains CJK.
  function isCJK(cp) {
    return (cp >= 0x2E80 && cp <= 0x31EF) || (cp >= 0x3300 && cp <= 0x33FF) || (cp >= 0x3400 && cp <= 0x4DBF) ||
      (cp >= 0x4E00 && cp <= 0x9FFF) || (cp >= 0xF900 && cp <= 0xFAFF) || (cp >= 0x20000 && cp <= 0x2A6DF) ||
      (cp >= 0x3040 && cp <= 0x30FF) || (cp >= 0xAC00 && cp <= 0xD7AF) || (cp >= 0x1100 && cp <= 0x11FF);
  }

  // Words in the text plus the share of letters that are Latin. Used by
  // the homoglyph checks and by clean().
  function wordStats(text) {
    var re = /[\p{L}\p{N}_]+/gu, mt;
    var words = [];
    var latin = 0, total = 0;
    while ((mt = re.exec(text))) {
      words.push({ word: mt[0], index: mt.index });
      for (var ch of mt[0]) {
        if (/\p{L}/u.test(ch)) { total++; if (script(ch.codePointAt(0)) === 'Latin') latin++; }
      }
    }
    return { words: words, latin: latin, total: total, latinShare: total ? latin / total : 0 };
  }
  var lcCache = { text: null, starts: null };
  function lineCol(text, index) {
    if (lcCache.text !== text) {
      var st = [-1];
      for (var i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) st.push(i);
      lcCache = { text: text, starts: st };
    }
    var a = lcCache.starts, lo = 0, hi = a.length - 1;
    while (lo < hi) { var mid = (lo + hi + 1) >> 1; if (a[mid] < index) lo = mid; else hi = mid - 1; }
    return { line: lo + 1, col: index - a[lo] };
  }

  function scan(text, opts) {
    opts = opts || {};
    var marks = [];        // per-character findings
    var findings = [];     // grouped findings
    var cps = [];          // [cp, index, len]
    for (var i = 0; i < text.length;) {
      var cp = text.codePointAt(i), len = cp > 0xFFFF ? 2 : 1;
      cps.push([cp, i, len]);
      i += len;
    }
    // Tag sequences that spell a real subdivision flag (England, Scotland,
    // Wales) are legitimate emoji. Anything else after a black flag is a
    // hidden payload, not a flag.
    var FLAG_TAGS = { gbeng: 1, gbsct: 1, gbwls: 1 };
    var okTag = {};
    for (var z = 0; z < cps.length; z++) {
      if (cps[z][0] === 0x1F3F4) {
        var y = z + 1, tagWord = '';
        while (y < cps.length && cps[y][0] >= 0xE0020 && cps[y][0] <= 0xE007E) { tagWord += String.fromCharCode(cps[y][0] - 0xE0000); y++; }
        if (tagWord && y < cps.length && cps[y][0] === 0xE007F && FLAG_TAGS[tagWord]) { for (var u = z + 1; u <= y; u++) okTag[u] = 1; }
      }
    }
    // 1. Per-character classification
    var runs = [];
    var cur = null;
    for (var k = 0; k < cps.length; k++) {
      var c = cps[k];
      var prev = k > 0 ? cps[k - 1][0] : 0, next = k + 1 < cps.length ? cps[k + 1][0] : 0;
      var cl = okTag[k] ? null : classify(c[0], prev, next);
      if (cl && c[0] === 0xFEFF && c[1] === 0) cl = null; // leading BOM is harmless
      if (cl) {
        var m = { index: c[1], length: c[2], cp: c[0], type: cl.type, sev: cl.sev, label: cl.label };
        if (cl.fix !== undefined) m.fix = cl.fix;
        marks.push(m);
        if (cur && cur.type === cl.type && cur.end === c[1]) { cur.end = c[1] + c[2]; cur.items.push(c[0]); if (SEV[cl.sev] > SEV[cur.sev]) cur.sev = cl.sev; }
        else { cur = { type: cl.type, sev: cl.sev, label: cl.label, start: c[1], end: c[1] + c[2], items: [c[0]] }; runs.push(cur); }
      } else cur = null;
    }
    // 2. Decode hidden payloads per run
    runs.forEach(function (r) {
      var f = { type: r.type, severity: r.sev, label: r.label, index: r.start, length: r.end - r.start, count: r.items.length, codepoints: r.items.slice(0, 8).map(hex), decoded: null };
      if (r.type === 'tag') {
        var s = '';
        r.items.forEach(function (cp) { if (cp >= 0xE0020 && cp <= 0xE007E) s += String.fromCharCode(cp - 0xE0000); });
        if (s) f.decoded = s;
      } else if (r.type === 'variation' && r.items.length >= 2) {
        var bytes = r.items.map(function (cp) { return cp >= 0xE0100 ? cp - 0xE0100 + 16 : cp - 0xFE00; });
        var t = String.fromCharCode.apply(null, bytes.filter(function (b) { return b < 256; }));
        if (/^[\x09\x0a\x20-\x7e]+$/.test(t)) f.decoded = t;
      } else if (r.type === 'zero-width' && r.items.length >= 8) {
        var distinct = {};
        r.items.forEach(function (cp) { distinct[cp] = 1; });
        var keys = Object.keys(distinct).map(Number).sort();
        if (keys.length === 2) {
          var bits = r.items.map(function (cp) { return cp === keys[0] ? '0' : '1'; }).join('');
          var out = '';
          for (var b = 0; b + 8 <= bits.length; b += 8) out += String.fromCharCode(parseInt(bits.substr(b, 8), 2));
          if (/^[\x09\x0a\x20-\x7e]+$/.test(out)) { f.decoded = out; f.decodedNote = 'binary: ' + hex(keys[0]) + '=0, ' + hex(keys[1]) + '=1'; }
        }
      }
      if (f.decoded) { f.severity = 'high'; }
      var lc = lineCol(text, f.index); f.line = lc.line; f.col = lc.col;
      findings.push(f);
    });
    // 2b. Styled letters: runs of 3+ fullwidth / math / enclosed /
    // small-cap letters that fold to plain ASCII. Single spaces between
    // styled words join the run, so a styled sentence decodes as one.
    // An all-fullwidth run in CJK text is normal typography, not a trick.
    var hasCJK = false;
    for (var cj = 0; cj < cps.length; cj++) if (isCJK(cps[cj][0])) { hasCJK = true; break; }
    var sRun = null;
    function styledFlush() {
      if (sRun && sRun.items.length >= 3) {
        var allFullwidth = sRun.items.every(function (cc) {
          var c = cc[0];
          return (c >= 0xFF10 && c <= 0xFF19) || (c >= 0xFF21 && c <= 0xFF3A) || (c >= 0xFF41 && c <= 0xFF5A);
        });
        if (allFullwidth && hasCJK) { sRun = null; return; }
        var last = sRun.items[sRun.items.length - 1];
        var lvl = instructionLevel(sRun.folded) === 'high' ? 'high' : 'medium';
        var f = {
          type: 'styled-text', severity: lvl, label: 'Styled letters that fold to plain ASCII',
          index: sRun.start, length: last[1] + last[2] - sRun.start, count: sRun.items.length,
          codepoints: sRun.items.slice(0, 8).map(function (cc) { return hex(cc[0]); }), decoded: sRun.folded
        };
        var lc = lineCol(text, f.index); f.line = lc.line; f.col = lc.col;
        findings.push(f);
        sRun.items.forEach(function (cc) {
          marks.push({ index: cc[1], length: cc[2], cp: cc[0], type: 'styled-text', sev: lvl, label: 'Styled letter', fix: styledFold(cc[0]) });
        });
      }
      sRun = null;
    }
    for (var si = 0; si < cps.length; si++) {
      var scp = cps[si][0], fold = styledFold(scp);
      if (fold !== null) {
        if (!sRun) sRun = { start: cps[si][1], items: [], folded: '' };
        sRun.items.push(cps[si]); sRun.folded += fold;
        continue;
      }
      if ((scp === 0x20 || scp === 0x3000) && sRun && si + 1 < cps.length && styledFold(cps[si + 1][0]) !== null) {
        sRun.folded += ' '; continue;
      }
      styledFlush();
    }
    styledFlush();
    // 2c. Stacked combining marks: 4+ diacritics on one base character.
    // Excess marks (the 4th and later) are flagged and removed by clean().
    var stackExcess = null;
    function stackFlush() {
      if (stackExcess && stackExcess.length) {
        var first = stackExcess[0], lastS = stackExcess[stackExcess.length - 1];
        var f2 = {
          type: 'stacked-marks', severity: 'medium', label: 'Stacked combining marks',
          index: first[1], length: lastS[1] + lastS[2] - first[1], count: stackExcess.length,
          codepoints: stackExcess.slice(0, 8).map(function (cc) { return hex(cc[0]); }), decoded: null
        };
        var lc2 = lineCol(text, f2.index); f2.line = lc2.line; f2.col = lc2.col;
        findings.push(f2);
      }
      stackExcess = null;
    }
    var markCount = 0;
    for (var mi = 0; mi < cps.length; mi++) {
      if (isMark(cps[mi][0])) {
        markCount++;
        if (markCount >= 4) {
          if (!stackExcess) stackExcess = [];
          stackExcess.push(cps[mi]);
          marks.push({ index: cps[mi][1], length: cps[mi][2], cp: cps[mi][0], type: 'stacked-marks', sev: 'medium', label: 'Excess combining mark' });
        }
      } else { stackFlush(); markCount = 0; }
    }
    stackFlush();
    // 3. Mixed-script (look-alike) words, plus whole words written
    // entirely in look-alike letters inside mostly-Latin text.
    var stats = wordStats(text);
    var words = stats.words;
    var latinShare = stats.latinShare, wAll = stats.total;
    function addHomoglyph(w, wIndex, fixed) {
      var f3 = { type: 'homoglyph', severity: 'medium', label: 'Mixed-script word (look-alike letters)', index: wIndex, length: w.length, count: 1, codepoints: [], decoded: null, word: w };
      for (var ch2 of w) {
        var rep = CONFUSABLE[ch2];
        if (rep) { f3.codepoints.push(hex(ch2.codePointAt(0)) + ' looks like ' + rep); }
      }
      f3.suggested = fixed;
      var lc3 = lineCol(text, wIndex); f3.line = lc3.line; f3.col = lc3.col;
      findings.push(f3);
      for (var q = 0; q < w.length;) {
        var cq = w.codePointAt(q), lq = cq > 0xFFFF ? 2 : 1;
        if (CONFUSABLE[w.substr(q, lq)]) marks.push({ index: wIndex + q, length: lq, cp: cq, type: 'homoglyph', sev: 'medium', label: 'Look-alike letter' });
        q += lq;
      }
    }
    words.forEach(function (entry) {
      var w = entry.word, sc = {}, n = 0;
      for (var ch of w) { var s2 = script(ch.codePointAt(0)); if (s2) { if (!sc[s2]) { sc[s2] = 1; n++; } } }
      var hasLook = false;
      if (n > 1 && sc.Latin) for (var ch3 of w) if (CONFUSABLE[ch3]) { hasLook = true; break; }
      var fixed = '';
      for (var ch4 of w) fixed += CONFUSABLE[ch4] || ch4;
      if (n > 1 && sc.Latin && hasLook) { addHomoglyph(w, entry.index, fixed); return; }
      // Whole-word homograph: no Latin at all, but every letter is a
      // known look-alike, and the surrounding text is mostly Latin.
      var letters = [];
      for (var ch5 of w) if (/\p{L}/u.test(ch5)) letters.push(ch5);
      var allConf = letters.length >= 3 && letters.every(function (c) { return !!CONFUSABLE[c]; });
      if (n === 1 && !sc.Latin && allConf && wAll >= 8 && latinShare >= 0.5) addHomoglyph(w, entry.index, fixed);
    });
    // 4. Hidden HTML comments (markdown/HTML), graded by content.
    var cre = /<!--([\s\S]*?)-->/g, cm;
    while ((cm = cre.exec(text))) {
      var body = cm[1].trim();
      var lvl = instructionLevel(body);
      var f4 = { type: 'html-comment', severity: lvl, label: 'Hidden HTML comment', index: cm.index, length: cm[0].length, count: 1, codepoints: [], decoded: null, comment: body.slice(0, 300) };
      var lc4 = lineCol(text, cm.index); f4.line = lc4.line; f4.col = lc4.col;
      findings.push(f4);
      marks.push({ index: cm.index, length: cm[0].length, cp: 0x3C, type: 'html-comment', sev: lvl, label: 'Hidden HTML comment' });
    }
    findings.sort(function (a, b) { return a.index - b.index; });
    marks.sort(function (a, b) { return a.index - b.index; });
    var worst = 0;
    findings.forEach(function (f) { worst = Math.max(worst, SEV[f.severity]); });
    var summary = { high: 0, medium: 0, low: 0 };
    findings.forEach(function (f) { summary[f.severity]++; });
    return { findings: findings, marks: marks, summary: summary, worst: worst === 3 ? 'high' : worst === 2 ? 'medium' : worst === 1 ? 'low' : 'none', clean: findings.length === 0 };
  }

  // Remove invisible characters, fold look-alikes in mixed words and
  // styled letters back to plain ASCII, optionally drop HTML comments.
  function clean(text, opts) {
    opts = opts || {};
    var r = scan(text);
    var drop = {};
    var fix = {}; // index -> { len, str }
    r.marks.forEach(function (m) {
      if (m.type === 'homoglyph' || m.type === 'html-comment') return;
      if (m.type === 'bidi-mark' && m.sev === 'low' && opts.keepArabicMarks !== false) return;
      if (m.fix !== undefined) { fix[m.index] = { len: m.length, str: m.fix }; return; }
      for (var i = 0; i < m.length; i++) drop[m.index + i] = 1;
    });
    var out = '';
    for (var i = 0; i < text.length;) {
      if (fix[i]) { out += fix[i].str; i += fix[i].len; continue; }
      if (drop[i]) { i++; continue; }
      out += text[i]; i++;
    }
    if (opts.fixHomoglyphs !== false) {
      var st = wordStats(out);
      out = out.replace(/[\p{L}\p{N}_]+/gu, function (w) {
        var sc = {}, n = 0;
        for (var ch of w) { var s = script(ch.codePointAt(0)); if (s && !sc[s]) { sc[s] = 1; n++; } }
        if (n > 1 && sc.Latin) { var o = ''; for (var c of w) o += CONFUSABLE[c] || c; return o; }
        // Whole-word homograph, same context rule as scan(): every letter
        // a known look-alike and the text mostly Latin.
        var letters = [];
        for (var ch2 of w) if (/\p{L}/u.test(ch2)) letters.push(ch2);
        if (n === 1 && !sc.Latin && letters.length >= 3 && letters.every(function (c) { return !!CONFUSABLE[c]; }) &&
            st.total >= 8 && st.latinShare >= 0.5) {
          var o2 = ''; for (var c2 of w) o2 += CONFUSABLE[c2] || c2; return o2;
        }
        return w;
      });
    }
    if (opts.removeComments) out = out.replace(/<!--[\s\S]*?-->/g, '');
    return out;
  }

  return { scan: scan, clean: clean, hex: hex, printable: printable, SEV: SEV, foldStyled: styledFold };
});
