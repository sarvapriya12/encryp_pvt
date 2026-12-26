// Builds the demo's sound from the cue list render.mjs --events wrote: node audio.mjs <events.json> <out.wav>
// Everything is synthesised here (no samples, no outside music), so there is nothing to license.
import { readFileSync, writeFileSync } from 'node:fs';

const SR = 44100;
const { duration, events } = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const N = Math.ceil(duration * SR);
const mus = [new Float32Array(N), new Float32Array(N)];   // music bus
const sfx = [new Float32Array(N), new Float32Array(N)];   // sound-effect bus
const rev = [new Float32Array(N), new Float32Array(N)];   // send to the reverb
let seed = 20261221;
const rnd = () => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed / 4294967296; };
const noise = () => rnd() * 2 - 1;
const TAU = Math.PI * 2;
const pan = p => [Math.cos((p + 1) * Math.PI / 4), Math.sin((p + 1) * Math.PI / 4)];

/* write fn(d) (d = seconds since the start) into a bus */
function put(bus, t, len, gain, p, fn, send = 0) {
  const [gl, gr] = pan(p), i0 = Math.max(0, Math.floor(t * SR)), i1 = Math.min(N, Math.floor((t + len) * SR));
  for (let i = i0; i < i1; i++) {
    const v = fn(i / SR - t) * gain;
    bus[0][i] += v * gl; bus[1][i] += v * gr;
    if (send) { rev[0][i] += v * send * gl; rev[1][i] += v * send * gr; }
  }
}
const hpNoise = () => { let prev = 0; return () => { const n = noise(), o = n - prev; prev = n; return o; }; };
const lpNoise = a => { let y = 0; return () => (y += a * (noise() - y)); };

/* ---- sound effects ---- */
const penta = [659.25, 783.99, 880, 987.77, 1174.66];
let navN = 0;
const sfxFn = {
  key(t) { const n = hpNoise(); put(sfx, t, .05, .5 * (.7 + rnd() * .3), (rnd() - .5) * .4, d => n() * Math.exp(-d * 520) + Math.sin(TAU * 150 * d) * Math.exp(-d * 90) * .6 + Math.sin(TAU * 2700 * d) * Math.exp(-d * 420) * .25); },
  enter(t) { const n = hpNoise(); put(sfx, t, .14, .8, 0, d => n() * Math.exp(-d * 260) * .8 + Math.sin(TAU * 105 * d) * Math.exp(-d * 38)); },
  line(t) { put(sfx, t, .08, .16, -.2, d => Math.sin(TAU * 1250 * d) * Math.exp(-d * 100)); },
  nav(t) { const f = penta[navN++ % penta.length]; put(sfx, t, .12, .2, (navN % 2 ? -.25 : .25), d => (Math.sin(TAU * f * d) + .3 * Math.sin(TAU * f * 2 * d)) * Math.exp(-d * 45)); },
  select(t) { [880, 1318.5].forEach((f, i) => put(sfx, t + i * .07, .3, .26, 0, d => Math.sin(TAU * f * d) * Math.exp(-d * 14), .15)); },
  open(t) { put(sfx, t, .9, .55, 0, d => Math.sin(TAU * (50 + 40 * Math.exp(-d * 9)) * d) * Math.exp(-d * 5)); sfxFn.whoosh(t - .05, .5); },
  open2(t) { sfxFn.whoosh(t - .15, .4, 1.4); put(sfx, t, .5, .22, 0, d => Math.sin(TAU * 440 * d) * Math.exp(-d * 9), .2); },
  whoosh(t, len = .45, g = 1) { const lp = lpNoise(.02); let y = 0; put(sfx, t, len, .3 * g, (rnd() - .5) * 1.2, d => { const x = d / len; y += (.02 + .6 * x * x) * (noise() - y); return y * Math.pow(Math.max(0, Math.sin(Math.PI * Math.min(1, x))), 1.5) * 2.2; }, .1); },
  scan(t, dur = 1) { let y = 0; put(sfx, t, dur, .3, 0, d => { const x = d / dur; y += (.01 + .5 * x) * (noise() - y); return y * 1.8 * x + Math.sin(TAU * (220 + 900 * x * x) * d) * .25 * x; }, .1);
    for (let k = 0; k < Math.floor(dur / .07); k++) { const f = penta[(k * 3) % 5] * 2; put(sfx, t + k * .07, .05, .05 + .06 * k / (dur / .07), (k % 2 ? .4 : -.4), d => Math.sin(TAU * f * d) * Math.exp(-d * 70)); } },
  done(t) { [659.25, 880, 1046.5, 1318.5].forEach((f, i) => put(sfx, t + i * .065, 1.5, .24, (i - 1.5) * .25, d => (Math.sin(TAU * f * d) + .3 * Math.sin(TAU * f * 2.76 * d)) * Math.exp(-d * 3.2), .6)); put(sfx, t, .4, .4, 0, d => Math.sin(TAU * 110 * d) * Math.exp(-d * 10)); },
  scroll(t) { const n = hpNoise(); put(sfx, t, .02, .22, (rnd() - .5) * .5, d => n() * Math.exp(-d * 400)); },
  cap(t) { put(sfx, t, .08, .1, 0, d => Math.sin(TAU * (520 - 140 * d * 12) * d) * Math.exp(-d * 55)); },
  wipe(t) { sfxFn.whoosh(t - .05, .4, 1.9); },
  hit(t) { const n = hpNoise(); put(sfx, t, 2.8, 1, 0, d => (Math.sin(TAU * (48 + 70 * Math.exp(-d * 22)) * d) * Math.exp(-d * 2.4) * .9 + Math.sin(TAU * 96 * d) * Math.exp(-d * 5) * .35 + n() * Math.exp(-d * 60) * .7), .45);
    [440, 659.25, 880, 1318.5].forEach(f => put(sfx, t, 2.4, .1, 0, d => Math.sin(TAU * f * d) * Math.exp(-d * 1.8), .7)); },
};
for (const e of events) { const f = sfxFn[e.k]; if (f) f(e.t, e.d); }

/* ---- music: 128 bpm, A minor, kick from the first Enter, full groove when the app opens ---- */
const BPM = 128, beat = 60 / BPM, T_BEAT = 3.0, T_FULL = 6.7;
const T_END = (events.find(e => e.k === 'wipe') || { t: duration - 3 }).t;
const roots = [55, 43.65, 65.41, 49], chords = [[220, 261.63, 329.63, 440], [174.61, 220, 261.63, 349.23], [196, 261.63, 329.63, 392], [196, 246.94, 293.66, 392]];
const arpN = [[440, 523.25, 659.25], [349.23, 440, 523.25], [523.25, 659.25, 783.99], [392, 493.88, 587.33]];
const bar = beat * 4;
const kicks = []; for (let t = Math.ceil(T_BEAT / beat) * beat; t < T_END - .02; t += beat) kicks.push(t);
const duck = new Float32Array(N); duck.fill(1);
for (const k of kicks) for (let i = Math.floor(k * SR); i < Math.min(N, Math.floor((k + .35) * SR)); i++) duck[i] = Math.min(duck[i], 1 - .65 * Math.exp(-(i / SR - k) / .1));
const sc = (a, b) => { for (let i = 0; i < N; i++) { a[0][i] += b[0][i]; a[1][i] += b[1][i]; } };
const side = [new Float32Array(N), new Float32Array(N)];  // music that is ducked by the kick
const mfn = (bus, t, len, g, p, fn) => put(bus, t, len, g, p, fn);

/* pad */
for (let b = 0; b * bar < T_END; b++) {
  const t0 = Math.max(.3, b * bar), ch = chords[b % 4];
  ch.forEach((f, vi) => [-7, 7].forEach(cents => { const ff = f * Math.pow(2, cents / 1200); let y = 0;
    mfn(side, b * bar, bar + .5, .035, (vi - 1.5) * .3, d => { const ph = (ff * d) % 1; y += .06 * ((ph * 2 - 1) - y); const a = Math.min(1, (d + (b * bar - t0 > 0 ? 0 : 0)) / .6) * Math.min(1, (bar + .5 - d) / .5); return y * a * Math.min(1, (b * bar + d - .3) / 1.8) * 3; }); }));
}
/* kick, hats, claps */
for (const k of kicks) { let ph = 0; mfn(mus, k, .45, .9, 0, d => { ph += TAU * (44 + 90 * Math.exp(-d * 32)) / SR; return Math.sin(ph) * Math.exp(-d * 8) + (d < .004 ? noise() * .5 : 0); }); }
for (let k = 0; k < kicks.length; k++) {
  const t = kicks[k], n = hpNoise();
  mfn(mus, t + beat / 2, .05, .1, .3, d => n() * Math.exp(-d * 110));
  if (t >= T_FULL) {
    const n2 = hpNoise(); mfn(mus, t + beat / 4, .03, .05, -.3, d => n2() * Math.exp(-d * 160)); const n3 = hpNoise(); mfn(mus, t + beat * .75, .03, .05, .3, d => n3() * Math.exp(-d * 160));
    if (k % 2 === 1) { for (let c = 0; c < 3; c++) { const n4 = hpNoise(); mfn(mus, t + c * .011, .2, .17, 0, d => n4() * Math.exp(-d * (c === 2 ? 22 : 90))); } }
  }
}
/* bass and pluck, once the app is open */
for (let t = Math.ceil(T_FULL / (beat / 2)) * (beat / 2); t < T_END - .05; t += beat / 2) {
  const bi = Math.floor(t / bar) % 4, step = Math.round(t / (beat / 2)), f = roots[bi] * (step % 4 === 3 ? 2 : 1); let y = 0;
  mfn(side, t, beat / 2, .5, 0, d => { const ph = (f * d) % 1; y += .07 * ((ph * 2 - 1) - y); return y * Math.exp(-d * 5) * 2.4; });
}
for (let t = Math.ceil(T_FULL / (beat / 4)) * (beat / 4), n = 0; t < T_END - .05; t += beat / 4, n++) {
  const bi = Math.floor(t / bar) % 4, step = Math.round(t / (beat / 4)), notes = arpN[bi], f = notes[[0, 2, 1, 2, 0, 1, 2, 1][step % 8]] * (step % 16 >= 12 ? 2 : 1), pp = step % 2 ? .5 : -.5;
  mfn(mus, t, .3, .07, pp, d => (Math.sin(TAU * f * d) * .6 + ((((f * d) % 1) * 2 - 1) > 0 ? .25 : -.25)) * Math.exp(-d * 13));
  mfn(mus, t + beat * .75, .3, .03, -pp, d => (Math.sin(TAU * f * d) * .6) * Math.exp(-d * 13));
}
for (let i = 0; i < N; i++) { side[0][i] *= duck[i]; side[1][i] *= duck[i]; }
sc(mus, side);
/* the music stops dead at the wipe */
const iEnd = Math.floor(T_END * SR);
for (let i = 0; i < N; i++) { const g = i < iEnd - 400 ? 1 : i < iEnd ? (iEnd - i) / 400 : 0; mus[0][i] *= g; mus[1][i] *= g; }

/* ---- reverb on the send ---- */
function reverb(inp, delays) {
  const out = new Float32Array(N);
  for (const dl of delays) { const buf = new Float32Array(N); for (let i = 0; i < N; i++) { const fb = i >= dl ? buf[i - dl] * .78 : 0; buf[i] = inp[i] + fb; out[i] += buf[i] * .25; } }
  return out;
}
const rl = reverb(rev[0], [1557, 1617, 1491, 1422]), rr = reverb(rev[1], [1580, 1640, 1514, 1445]);

/* ---- mix, soft limit, fades ---- */
const out = [new Float32Array(N), new Float32Array(N)];
let peak = 0;
for (let i = 0; i < N; i++) {
  const t = i / SR, fadeIn = Math.min(1, t / .15), fadeOut = Math.min(1, (duration - t) / .9);
  for (let c = 0; c < 2; c++) {
    const v = (mus[c][i] * .62 + sfx[c][i] + (c ? rr[i] : rl[i]) * .6) * fadeIn * fadeOut;
    out[c][i] = Math.tanh(v * 1.25) / Math.tanh(1.25); peak = Math.max(peak, Math.abs(out[c][i]));
  }
}
const norm = .89 / peak;
const pcm = Buffer.alloc(N * 4);
for (let i = 0; i < N; i++) for (let c = 0; c < 2; c++) pcm.writeInt16LE(Math.max(-32768, Math.min(32767, Math.round(out[c][i] * norm * 32767))), i * 4 + c * 2);
const hdr = Buffer.alloc(44);
hdr.write('RIFF', 0); hdr.writeUInt32LE(36 + pcm.length, 4); hdr.write('WAVEfmt ', 8); hdr.writeUInt32LE(16, 16); hdr.writeUInt16LE(1, 20); hdr.writeUInt16LE(2, 22);
hdr.writeUInt32LE(SR, 24); hdr.writeUInt32LE(SR * 4, 28); hdr.writeUInt16LE(4, 32); hdr.writeUInt16LE(16, 34); hdr.write('data', 36); hdr.writeUInt32LE(pcm.length, 40);
writeFileSync(process.argv[3], Buffer.concat([hdr, pcm]));
console.log('wrote', process.argv[3], (N / SR).toFixed(1) + ' s, peak before normalise ' + peak.toFixed(2));
