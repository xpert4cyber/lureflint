const fs = require('fs');
const vm = require('vm');
const path = require('path');

const ctx = {
  window: {},
  globalThis: {},
  TextEncoder,
  TextDecoder,
  atob: (s) => Buffer.from(s, 'base64').toString('binary'),
  btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
  Uint8Array, Uint32Array, Int8Array, DataView, ArrayBuffer, Math, Number, String, Array, Object, Set, RegExp, Date, JSON,
  decodeURIComponent, encodeURIComponent, console
};
ctx.window = ctx;
ctx.globalThis = ctx;

for (const f of ['crypto-utils.js', 'qr-decoder.js', 'dissector.js', 'samples.js']) {
  const code = fs.readFileSync(path.join(__dirname, '..', 'assets', 'js', f), 'utf8');
  vm.runInNewContext(code, ctx, { filename: f });
}

(async () => {
  const samples = ctx.LureSamples;
  for (const [key, s] of Object.entries(samples)) {
    const res = await ctx.LureDissector.analyze(s.content, { filename: s.filename });
    console.log(
      `[${key}] type=${res.meta.inputType} score=${res.riskScore} (${res.verdict}) ` +
      `findings=${res.findings.length} cf=${res.clickfix.length} svg=${res.svgFindings.length} ` +
      `qr=${res.qrResults.length}${res.qrResults[0] ? '(' + res.qrResults[0].text + ')' : ''} ` +
      `blobs=${res.smuggled.length}${res.smuggled[0] ? '(' + res.smuggled[0].magic.ext + ',xor=' + (res.smuggled[0].xorCandidates[0]?.keyHex || '-') + ')' : ''}`
    );
    if (key === 'clickfix' && res.clickfix[0]) {
      console.log('   ClickFix decoded:', res.clickfix[0].deobfuscation.decoded);
    }
    if (key === 'smuggling-xor' && res.smuggled[0]) {
      console.log('   Smuggled SHA-256:', res.smuggled[0].sha256);
    }
  }
})();
