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
    return null;
  }
  // Common look-alikes (Cyrillic/Greek -> Latin), used only inside mixed-script words.
  var CONFUSABLE = {
    'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'һ': 'h', 'ԛ': 'q', 'ԝ': 'w',
    'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'І': 'I', 'Ј': 'J', 'Ѕ': 'S',
    'α': 'a', 'ο': 'o', 'ρ': 'p', 'ν': 'v', 'ι': 'i', 'κ': 'k', 'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Υ': 'Y', 'Χ': 'X'
  };

  function printable(s) {
    var out = '';
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      out += (c >= 32 && c < 127) || c === 10 || c === 9 ? s[i] : (c === 13 ? '' : '?');
    }
    return out;
  }

  // Classify one code point. Returns {type,sev,label} or null.
  function classify(cp, prev, next) {
    if (cp >= 0xE0000 && cp <= 0xE007F) return { type: 'tag', sev: 'high', label: 'Unicode tag character' };
    if (cp >= 0xE0100 && cp <= 0xE01EF) return { type: 'variation', sev: 'high', label: 'Variation selector (supplement)' };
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
    if (cp === 0x00AD) return { type: 'soft-hyphen', sev: 'low', label: 'Soft hyphen' };
    if (cp === 0x034F || cp === 0x115F || cp === 0x1160 || cp === 0x3164 || cp === 0xFFA0 || cp === 0x17B4 || cp === 0x17B5)
      return { type: 'blank-letter', sev: 'medium', label: 'Invisible filler letter' };
    if (cp === 0x00A0 || (cp >= 0x2000 && cp <= 0x200A) || cp === 0x202F || cp === 0x205F || cp === 0x3000 || cp === 0x1680)
      return { type: 'odd-space', sev: 'low', label: 'Unusual space' };
    if (cp >= 0x2061 && cp <= 0x2064) return { type: 'invisible-op', sev: 'medium', label: 'Invisible math operator' };
    if ((cp < 32 && cp !== 9 && cp !== 10 && cp !== 13) || cp === 0x7F || (cp >= 0x80 && cp <= 0x9F))
      return { type: 'control', sev: 'low', label: 'Control character' };
    if (cp >= 0xFFF9 && cp <= 0xFFFB) return { type: 'control', sev: 'medium', label: 'Interlinear annotation' };
    return null;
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
    // Tag sequences that follow a black flag (England, Scotland, Wales flags) are legitimate emoji.
    var okTag = {};
    for (var z = 0; z < cps.length; z++) {
      if (cps[z][0] === 0x1F3F4) {
        var y = z + 1;
        while (y < cps.length && cps[y][0] >= 0xE0020 && cps[y][0] <= 0xE007E) y++;
        if (y > z + 1 && y < cps.length && cps[y][0] === 0xE007F && y - z - 1 <= 8) { for (var u = z + 1; u <= y; u++) okTag[u] = 1; }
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
        r.items.forEach(function (cp) { if (cp >= 0xE0020 && cp <= 0xE007E) s += String.fromCharCode(cp - 0xE0000); else if (cp === 0xE0020 + 0) s += ' '; });
        if (s) f.decoded = s;
      } else if (r.type === 'variation' && r.items.length >= 4) {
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
    // 3. Mixed-script (look-alike) words
    var re = /[\p{L}\p{N}_]+/gu, mt;
    while ((mt = re.exec(text))) {
      var w = mt[0], sc = {}, n = 0;
      for (var ch of w) { var s2 = script(ch.codePointAt(0)); if (s2) { if (!sc[s2]) { sc[s2] = 1; n++; } } }
      var hasLook = false;
      if (n > 1 && sc.Latin) for (var ch3 of w) if (CONFUSABLE[ch3]) { hasLook = true; break; }
      if (n > 1 && sc.Latin && hasLook) {
        var f2 = { type: 'homoglyph', severity: 'medium', label: 'Mixed-script word (look-alike letters)', index: mt.index, length: w.length, count: 1, codepoints: [], decoded: null, word: w };
        var fixed = '';
        for (var ch2 of w) {
          var rep = CONFUSABLE[ch2];
          if (rep) { f2.codepoints.push(hex(ch2.codePointAt(0)) + ' looks like ' + rep); }
          fixed += rep || ch2;
        }
        f2.suggested = fixed;
        var lc2 = lineCol(text, mt.index); f2.line = lc2.line; f2.col = lc2.col;
        findings.push(f2);
        for (var q = 0; q < w.length;) {
          var cq = w.codePointAt(q), lq = cq > 0xFFFF ? 2 : 1;
          if (CONFUSABLE[w.substr(q, lq)]) marks.push({ index: mt.index + q, length: lq, cp: cq, type: 'homoglyph', sev: 'medium', label: 'Look-alike letter' });
          q += lq;
        }
      }
    }
    // 4. Hidden HTML comments (markdown/HTML)
    var cre = /<!--([\s\S]*?)-->/g, cm;
    while ((cm = cre.exec(text))) {
      var body = cm[1].trim();
      var f3 = { type: 'html-comment', severity: /\b(ignore|instruction|assistant|system|prompt|secret|do not tell|you must|exfiltrate|curl|http)/i.test(body) ? 'high' : 'low', label: 'Hidden HTML comment', index: cm.index, length: cm[0].length, count: 1, codepoints: [], decoded: null, comment: body.slice(0, 300) };
      var lc3 = lineCol(text, cm.index); f3.line = lc3.line; f3.col = lc3.col;
      findings.push(f3);
      marks.push({ index: cm.index, length: cm[0].length, cp: 0x3C, type: 'html-comment', sev: f3.severity, label: 'Hidden HTML comment' });
    }
    findings.sort(function (a, b) { return a.index - b.index; });
    marks.sort(function (a, b) { return a.index - b.index; });
    var worst = 0;
    findings.forEach(function (f) { worst = Math.max(worst, SEV[f.severity]); });
    var summary = { high: 0, medium: 0, low: 0 };
    findings.forEach(function (f) { summary[f.severity]++; });
    return { findings: findings, marks: marks, summary: summary, worst: worst === 3 ? 'high' : worst === 2 ? 'medium' : worst === 1 ? 'low' : 'none', clean: findings.length === 0 };
  }

  // Remove invisible characters, fold look-alikes in mixed words, optionally drop HTML comments.
  function clean(text, opts) {
    opts = opts || {};
    var r = scan(text);
    var drop = {};
    r.marks.forEach(function (m) {
      if (m.type === 'odd-space') return;
      if (m.type === 'bidi-mark' && m.sev === 'low' && opts.keepArabicMarks !== false) return;
      if (m.type === 'homoglyph' || m.type === 'html-comment') return;
      for (var i = 0; i < m.length; i++) drop[m.index + i] = 1;
    });
    var spaces = {};
    r.marks.forEach(function (m) { if (m.type === 'odd-space') spaces[m.index] = 1; });
    var out = '';
    for (var i = 0; i < text.length; i++) {
      if (drop[i]) continue;
      out += spaces[i] ? ' ' : text[i];
    }
    if (opts.fixHomoglyphs !== false) {
      out = out.replace(/[\p{L}\p{N}_]+/gu, function (w) {
        var sc = {}, n = 0;
        for (var ch of w) { var s = script(ch.codePointAt(0)); if (s && !sc[s]) { sc[s] = 1; n++; } }
        if (n < 2 || !sc.Latin) return w;
        var o = ''; for (var c of w) o += CONFUSABLE[c] || c; return o;
      });
    }
    if (opts.removeComments) out = out.replace(/<!--[\s\S]*?-->/g, '');
    return out;
  }

  return { scan: scan, clean: clean, hex: hex, printable: printable, SEV: SEV };
});
